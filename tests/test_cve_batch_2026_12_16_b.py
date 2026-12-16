"""2026-12-16 (b): the 13 records the 16 Dec work order names that the first section of the day
does not, published on 15 and 16 December; the watcher has filed none of them.

None gets a pin. nono's names `pkg:cargo/nono-cli`, so after `aak update` AAK-KNOWN-VULN-001
reports it; ORBIT's voice WebSocket, Flowise's enterprise API, LiteLLM's JVN record, stakpak's
auto-approve and AstrBot's provider record are reported by nothing; the seven Loom for AWS records
are out of scope, since Loom ships only from its repository.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-16. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"

ORBIT_VOICE, FLOWISE, LITELLM, STAKPAK, NONO, ASTRBOT = (
    "CVE-2026-152635", "CVE-2026-151542", "CVE-2026-149240", "CVE-2026-153064", "CVE-2026-152880",
    "CVE-2026-152752")
LOOM = tuple(f"CVE-2026-{n}" for n in range(150478, 150485))
NOT_REPORTED = (ORBIT_VOICE, FLOWISE, LITELLM, STAKPAK, ASTRBOT)
RECORDS = (*NOT_REPORTED, NONO, *LOOM)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


# ---- the saved records ----------------------------------------------------------------------


def test_every_record_is_saved_and_published_on_15_or_16_december() -> None:
    assert len(RECORDS) == len(set(RECORDS)) == 13
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve and record["published"][:10] in ("2026-12-15", "2026-12-16"), cve


@pytest.mark.parametrize(("cve", "words"), [
    (ORBIT_VOICE, ("before 2.23.2", "/ws/voice/{adapter_name}", "without an API key")),
    (FLOWISE, ("up to 3.1.4", "OrganizationService.updateOrganization")),
    (LITELLM, ("LiteLLM", "other tenants")),
    (STAKPAK, ("up to 0.3.88", "AutoApproveManager::new")),
    (NONO, ("through 0.83.0", "enforce_official_pack_status")),
    (ASTRBOT, ("up to 4.30.4", "_resolve_using_provider")),
    ("CVE-2026-150480", ("Loom for AWS before 1.9.0",)),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_each_row_gives_the_record_s_score() -> None:
    rows = _rows()
    for cve in RECORDS:
        metrics = _nvd(cve)["cve"]["metrics"]
        v31 = metrics.get("cvssMetricV31") or []
        cell = (f"{v31[0]['cvssData']['baseScore']:.1f}" if v31
                else f"{metrics['cvssMetricV40'][0]['cvssData']['baseScore']:.1f} (4.0)")
        assert f"| {cve} | {cell} |" in rows[cve], cve


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_nvd_names_only_nono_s_package() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(NONO), package_map) == [("crates.io", "nono-cli", "packageURL")]
    (entry,) = _entries(NONO)
    assert entry["ranges"] == [{"introduced": "0", "last_affected": "0.83.0"}]
    for cve in (*NOT_REPORTED, *LOOM):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [] and _entries(cve) == [], cve


def test_after_aak_update_nono_is_reported_in_a_cargo_lock(tmp_path: Path) -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd(_entries(NONO), None)
    collector.write(now=NOW)
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "nono-cli"\nversion = "0.83.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n', encoding="utf-8")
    findings = run_scan(project_root=tmp_path, rules=[KNOWN]).findings
    assert NONO in {cve for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def test_no_rule_names_them_and_no_floor_moves() -> None:
    for cve in RECORDS:
        assert not [r for r in RULES.values() if cve in r.cve_references], cve
    rows = {pin.rule_id: pin for pin in mcp_cve_pins_2026_07._PINS}
    assert rows["AAK-MCP-ASTRBOT-CVE-2026-15501-001"].floor == (4, 25, 3)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1216_b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


# The second section of the day: `(b, unreleased)` until the release cut writes `(v<version>, b)`.
_HEADING = re.compile(r"\n## 2026-12-16 \((?:b, unreleased|v\d+\.\d+\.\d+, b)\): 13 records")
_LABEL = re.compile(r"\((?:b, unreleased|v\d+\.\d+\.\d+, b)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[match.start():text.index("\n## ", match.start() + 1)]


def _without_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[:match.start()] + text[text.index("\n## ", match.start() + 1):]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_those_it_reaches(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert filed and set(filed) <= set(RECORDS)
    w = _watcher()
    for cve in sorted(set(RECORDS) - set(filed)):
        assert not w.is_relevant(_text(cve)), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS)
    scores = [float(row.split(" | ")[1].split()[0]) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for cve, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert ("out of scope" in row.lower()) is (cve in LOOM), cve
    for cve in NOT_REPORTED:
        assert "**Not reported**" in rows[cve], cve
    assert "**Advisory feed, after `aak update`**" in rows[NONO]


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {ORBIT_VOICE} (not filed): not reported",
        "### Seven Loom for AWS records (not filed): out of scope",
        f"### {FLOWISE} (not filed): not reported",
        f"### {LITELLM} (not filed): not reported",
        f"### {STAKPAK} (not filed): not reported",
        f"### {NONO} (not filed): left to the advisory feed",
        f"### {ASTRBOT} (not filed): not reported",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-16 (LABEL): 13 records the watcher has not filed, 1 left to the advisory feed, "
        "5 not reported, 7 out of scope")


def test_the_section_names_no_record_or_older_rule_it_does_not_dispose() -> None:
    """The AWS bulletin's two other Loom records, LiteLLM's candidate advisories and the
    Flowise rule's own record stay unnamed: any id here is never filed."""
    assert set(_IDS.findall(_section())) == set(RECORDS)
    assert "AAK-FLOWISE-CVE" not in _section() and "AAK-MCP-ASTRBOT-CVE" not in _section()


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("tags 1.0.0, 1.1.0, 1.2.0 and 2.19.1 have the keyless branch",
                 "Projects installed only by `git clone` are out of scope. Reopens if Loom publishes",
                 "presence-only Flowise rule of 2026-11-11",
                 "1.106.12, published after 1.108.0, is still unscoped",
                 "approves `run_command` from v0.2.28",
                 "measured on 0.83.0",
                 "The AstrBot pin's 4.25.3 floor stays",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-16" for m in _DATED.finditer(text) if m.start() < match.start())
    first = re.search(r"\n## 2026-12-16 \((?:unreleased|v\d+\.\d+\.\d+)\): 44 records", text)
    assert first and match.start() < first.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1216_b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_loom_out_of_scope_and_the_rest_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in LOOM:
        assert cve in out_of_scope and cve not in shipped, cve
    for cve in (*NOT_REPORTED, NONO):
        assert shipped[cve][0] == date(2026, 12, 16) and cve not in out_of_scope, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
