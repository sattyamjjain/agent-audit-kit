"""2026-12-22 (c): DelphiMVCFramework's CVE-2026-102651, the one record the 0.7.15 watcher dry
run found waiting, published that day at 18:19 UTC and not yet filed.

DelphiMVCFramework is a Delphi library that ships as Object Pascal source and release archives on
GitHub. AAK reads no Delphi package manifest and no Delphi source, so the record is out of scope.

NVD's API record is saved unedited under tests/fixtures/nvd_cna, as the API returned it on
2026-12-22. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
DMVC = "CVE-2026-102651"
ADVISORY = "GHSA-hgv7-ch4w-2f47"


def _nvd() -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{DMVC}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln["cve"]


def _text() -> str:
    (text,) = [d["value"] for d in _nvd()["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


# ---- the saved record -----------------------------------------------------------------------


def test_the_record_is_github_s_and_published_on_22_december() -> None:
    record = _nvd()
    assert record["id"] == DMVC and record["published"][:10] == "2026-12-22"
    assert record["sourceIdentifier"] == "security-advisories@github.com"
    assert record["vulnStatus"] == "Received"
    assert "configurations" not in record   # no CPE, no package
    (weakness,) = record["weaknesses"]
    assert [d["value"] for d in weakness["description"]] == ["CWE-798"]


def test_what_the_record_says() -> None:
    for word in ("DelphiMVCFramework", "3.5.0-silicon-rc4 and earlier", "JWT middleware",
                 "publicly known signing secret", "Version 3.5.0-silicon-rc5 fixes the issue"):
        assert word in _text(), word


def test_its_references_are_github_only() -> None:
    urls = {r["url"] for r in _nvd()["references"]}
    assert all(u.startswith("https://github.com/danieleteti/delphimvcframework/") for u in urls)
    assert f"https://github.com/danieleteti/delphimvcframework/security/advisories/{ADVISORY}" in urls
    assert "https://github.com/danieleteti/delphimvcframework/releases/tag/v3.5.0-silicon" in urls


def test_the_row_gives_the_record_s_score() -> None:
    (metric,) = _nvd()["metrics"]["cvssMetricV31"]
    assert metric["cvssData"]["baseScore"] == 8.2
    assert _row().startswith(f"| {DMVC} | 8.2 |")


def test_no_rule_names_it() -> None:
    assert not [r for r in RULES.values() if DMVC in r.cve_references]


# ---- what AAK reads, measured ----------------------------------------------------------------

BOSS = {"name": "app", "dependencies": {"github.com/danieleteti/delphimvcframework": "v3.5.0-silicon-rc4"}}
PROGRAM = """program App;
uses MVCFramework, MVCFramework.Middleware.JWT;
begin
  Engine.AddMiddleware(TMVCJWTAuthenticationMiddleware.Create(TAuthHandler.Create));
end.
"""


@pytest.mark.shipped_feeds
def test_a_project_stating_an_affected_release_gets_no_finding_for_it(tmp_path: Path) -> None:
    (tmp_path / "boss.json").write_text(json.dumps(BOSS, indent=2), encoding="utf-8")
    (tmp_path / "App.dpr").write_text(PROGRAM, encoding="utf-8")
    findings = run_scan(project_root=tmp_path).findings
    assert not [f for f in findings
                if DMVC in " ".join((f.title, f.description, f.evidence, *f.cve_references))]


@pytest.mark.shipped_feeds
def test_the_bundled_feed_holds_no_entry_for_it() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    held = {i for key in ("entries", "nvd", "repo_advisories") for e in data.get(key) or []
            for i in (e.get("id"), *(e.get("aliases") or []), *(e.get("advisories") or []))}
    assert DMVC not in held and ADVISORY not in held


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1222_dmvc", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [{"cve": _nvd()}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


# The third section of the day, written after the 0.7.15 cut: `(v0.7.15, c)`, or `(c, unreleased)`.
_HEADING = re.compile(r"\n## 2026-12-22 \((?:c, unreleased|v\d+\.\d+\.\d+, c)\): 1 record ")
_LABEL = re.compile(r"\((?:c, unreleased|v\d+\.\d+\.\d+, c)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _bounds(text: str) -> tuple[int, int]:
    match = _HEADING.search(text)
    assert match
    return match.start(), text.index("\n## ", match.start() + 1)


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    start, end = _bounds(text)
    return text[start:end]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert DMVC in w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_it(tmp_path: Path) -> None:
    text = LEDGER.read_text(encoding="utf-8")
    start, end = _bounds(text)
    (tmp_path / "ledger.md").write_text(text[:start] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == [DMVC]


# ---- the ledger -----------------------------------------------------------------------------


def _row() -> str:
    (row,) = [line for line in _section().splitlines() if line.startswith("| CVE-")]
    return row


def test_the_row() -> None:
    row = _row()
    assert row.startswith(f"| {DMVC} | 8.2 | DelphiMVCFramework (Delphi source on GitHub) | **Out of scope**, non-pinnable: ")
    assert row.rstrip().endswith("| not filed |")


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {DMVC} (not filed): out of scope"]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-22 (LABEL): 1 record the watcher has not filed, 1 out of scope")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    assert set(_IDS.findall(_section())) == {DMVC, ADVISORY}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("The record names no package and no CPE",
                 "is not in GitHub's global advisory database",
                 "AAK reads no Delphi package manifest and no Delphi source",
                 "A reader for a Delphi package manager's manifest would reopen it",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    start, _end = _bounds(text)
    assert all(m.group(1) >= "2026-12-22" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1222_dmvc", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_it_as_out_of_scope() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert DMVC in out_of_scope and DMVC not in shipped


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    assert published[DMVC] == _nvd()["published"]
