"""2026-12-08, group e: two Obot records the CVE watcher had not filed, joined to one rule.

* CVE-2026-145653 (Obot, image): the OAuth sign-in to a remote MCP server stored the upstream
  token for the user who started it without checking who finished it. From v0.8.0.
* CVE-2026-145652 (Obot, image): URL template values moved a remote catalog entry's connection,
  and its admin-set static header values, to another host. From v0.12.0.

Both are fixed in v0.28.2, the release that fixed CVE-2026-145651, so both join
AAK-MCP-OBOT-CVE-2026-145651-001 (HIGH, every tag below v0.28.2), whose image row is now one row
per stretch so the evidence names only the records a tag's release has.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-08. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

CSRF, SIGN_IN, TEMPLATE = "CVE-2026-145651", "CVE-2026-145653", "CVE-2026-145652"
SIGN_IN_GHSA, TEMPLATE_GHSA, CSRF_GHSA = "GHSA-gjv5-3gxw-g748", "GHSA-89qx-gch8-6rcw", "GHSA-jwgp-hqmv-m4p6"
RECORDS = (SIGN_IN, TEMPLATE)
OBOT_PIN = "AAK-MCP-OBOT-CVE-2026-145651-001"
OBOT_IMAGE = "ghcr.io/obot-platform/obot"
MODULE = "github.com/obot-platform/obot"

# record -> the issue the watcher filed it under; both were disposed before filing.
ISSUES: dict[str, str] = {cve: "not filed" for cve in RECORDS}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _obot(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule_id == OBOT_PIN]


def _tag_findings(root: Path, tag: str) -> list[Finding]:
    _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {OBOT_IMAGE}:{tag}\n")
    return _obot(container_image_pins.scan(root)[0])


def _named(finding: Finding) -> list[str]:
    return [cve for cve in (CSRF, SIGN_IN, TEMPLATE) if cve in finding.evidence]


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading NVD's two records; OSV
    holds them only under their CVE ids, with git ranges, which the feed does not read."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _gomod(root: Path, version: str) -> Path:
    return _write(root, "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire {MODULE} {version}\n")


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: level for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (SIGN_IN, "Obot 0.8.0 before 0.28.2 does not verify that the user completing an OAuth sign-in"),
    (TEMPLATE, "Obot from 0.12.0 before 0.28.2 contains a URL template injection vulnerability"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == "disclosure@vulncheck.com"
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "score", "band", "cwe"), [
    (SIGN_IN, 8.7, "HIGH", "CWE-352"),
    (TEMPLATE, 6.3, "MEDIUM", "CWE-20"),
])
def test_scores_decide_each_band(cve: str, score: float, band: str, cwe: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, band)
    assert [d["value"] for w in _nvd(cve)["cve"]["weaknesses"] for d in w["description"]] == [cwe]


def test_the_cvss_4_score_alone_would_say_critical_and_the_rule_stays_high() -> None:
    """VulnCheck's CVSS 4.0 vector scores the sign-in record 9.3; its 3.1 score, the vendor's,
    is 8.7, the one the watcher reads. The ledger says why the rule stays HIGH."""
    (metric,) = _nvd(SIGN_IN)["cve"]["metrics"]["cvssMetricV40"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (9.3, "CRITICAL")
    assert RULES[OBOT_PIN].severity is Severity.HIGH


@pytest.mark.parametrize(("cve", "ghsa"), [(SIGN_IN, SIGN_IN_GHSA), (TEMPLATE, TEMPLATE_GHSA)])
def test_records_cite_the_vendor_advisory(cve: str, ghsa: str) -> None:
    urls = [r["url"] for r in _nvd(cve)["cve"]["references"]]
    assert f"https://github.com/obot-platform/obot/security/advisories/{ghsa}" in urls


@pytest.mark.parametrize("cve", RECORDS)
def test_each_record_names_the_go_module_alone(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == [("Go", MODULE, "packageURL")]


def test_the_record_ranges() -> None:
    assert [(e["name"], e["ranges"]) for e in _entries(SIGN_IN)] == [
        (MODULE, [{"introduced": "0.8.0", "fixed": "0.28.2"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(TEMPLATE)] == [
        (MODULE, [{"introduced": "0.12.0", "fixed": "0.28.2"}])]


# ---- the joined rule ------------------------------------------------------------------------


def test_both_records_join_the_obot_rule() -> None:
    rule = RULES[OBOT_PIN]
    assert rule.cve_references == [CSRF, SIGN_IN, TEMPLATE]
    assert rule.severity is Severity.HIGH
    assert rule.owasp_mcp_references == ["MCP07:2025", "MCP01:2025", "MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI03", "ASI04"]
    assert "<" not in rule.title and ">" not in rule.title and "below v0.28.2" in rule.title
    for text in (SIGN_IN, TEMPLATE, SIGN_IN_GHSA, TEMPLATE_GHSA, "From v0.8.0", "From v0.12.0", "49266c77",
                 "7c881b37", "7068cae0", "absent at v0.7.1", "v0.12.0-rc1", "v0.11.0"):
        assert text in rule.description


def test_the_limitations_state_each_records_lower_bound() -> None:
    limitations = RULES[OBOT_PIN].limitations
    assert (f"{CSRF} on every tag, {SIGN_IN} from v0.8.0 and {TEMPLATE} from v0.12.0, so a tag below "
            "v0.8.0 is reported for the first alone") in limitations
    assert "though `main-20261113` was built before the three fixes merged" in limitations
    assert "after `aak update` AAK-KNOWN-VULN-001 reports a go.mod that requires it below v0.28.2" in limitations
    assert limitations.endswith(IMAGE_ENDING) and "Reads image references only" in limitations


def test_one_row_per_stretch() -> None:
    rows = [(p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id == OBOT_PIN]
    assert rows == [
        ((0, 8, 0), None, (CSRF,), False, None),
        ((0, 12, 0), (0, 8, 0), (CSRF, SIGN_IN), False, None),
        ((0, 28, 2), (0, 12, 0), (CSRF, SIGN_IN, TEMPLATE), False, None),
    ]
    assert {p.image for p in container_image_pins._PINS if p.rule_id == OBOT_PIN} == {OBOT_IMAGE}


# Every GHCR tag shape around the bounds, release candidates and two-part tags included.
_TAGS = ("v0.4.0", "v0.7.0", "v0.7.1", "0.7", "v0.8.0-rc1", "v0.8.0-rc3", "v0.8.0", "0.8", "v0.11.0-rc1",
         "v0.11.0", "0.11", "v0.12.0-rc1", "v0.12.0", "v0.12.1-rc1", "0.12", "v0.16-4-rc1", "v0.27.0",
         "v0.28.0-alpha1", "v0.28.1-rc2", "v0.28.1", "0.28", "v0.28.2-rc1", "v0.28.2", "v0.29.0", "0.29",
         "latest", "main", "main-20261113", "demo", "prod")


@pytest.mark.parametrize("tag", _TAGS)
def test_every_tag_reported_before_is_reported_once_and_no_other(tag: str) -> None:
    """The split changes what the evidence names, never which tags the rule reports."""
    before = container_image_pins._ImagePin(OBOT_PIN, "Obot", OBOT_IMAGE, (0, 28, 2), "below v0.28.2",
                                            "Fixed in v0.28.2.", (CSRF,))
    rows = [p for p in container_image_pins._PINS if p.rule_id == OBOT_PIN]
    hits = [p for p in rows if container_image_pins._affected(tag, p)]
    assert len(hits) == (1 if container_image_pins._affected(tag, before) else 0)


@pytest.mark.parametrize(("tag", "named"), [
    ("v0.4.0", [CSRF]),                       # the oldest release on GHCR
    ("v0.7.1", [CSRF]),                       # no mcpgateway/oauth package
    ("0.7", [CSRF]),
    ("v0.8.0-rc1", [CSRF, SIGN_IN]),          # the callback is already in the release candidate
    ("v0.8.0", [CSRF, SIGN_IN]),
    ("0.8", [CSRF, SIGN_IN]),
    ("v0.11.0", [CSRF, SIGN_IN]),             # URL templates, but no static header value
    ("v0.12.0-rc1", [CSRF, SIGN_IN, TEMPLATE]),  # MCPHeader gets its static Value
    ("v0.12.0", [CSRF, SIGN_IN, TEMPLATE]),
    ("v0.28.1", [CSRF, SIGN_IN, TEMPLATE]),   # the last release before the fixes
    ("v0.28.1-rc2", [CSRF, SIGN_IN, TEMPLATE]),
    ("v0.28.2-rc1", None),                    # the v0.28.2 commit: all three fixes
    ("v0.28.2", None),
    ("0.28", None),                           # the line's newest patch is fixed
    ("v0.29.0", None),
    ("latest", None),                         # the v0.29.0 digest on 2026-12-08
    ("main-20261113", None),                  # built before the fixes, but states no version
])
def test_obot_tags_and_the_records_each_names(tmp_path: Path, tag: str, named: list[str] | None) -> None:
    found = _tag_findings(tmp_path, tag)
    assert len(found) == (0 if named is None else 1)
    if named is not None:
        assert _named(found[0]) == named and found[0].severity is Severity.HIGH


def test_evidence_names_the_stretch() -> None:
    found = _obot(run_scan(CVES / "cve-2026-145653-obot" / "vulnerable").findings)
    assert [f.evidence for f in found] == [
        "`ghcr.io/obot-platform/obot:v0.8.0` in docker-compose.yml: Obot from v0.8.0 below v0.28.2 "
        f"({CSRF}, {SIGN_IN}). Fixed in v0.28.2."]


@pytest.mark.parametrize(("fixture", "cve", "reader"), [
    ("cve-2026-145653-obot", SIGN_IN, "docker-compose.yml"),
    ("cve-2026-145652-obot", TEMPLATE, "values.yaml"),
])
def test_fixture_sets(fixture: str, cve: str, reader: str) -> None:
    (vulnerable,) = _obot(run_scan(CVES / fixture / "vulnerable").findings)
    assert cve in vulnerable.evidence and vulnerable.severity is Severity.HIGH
    assert vulnerable.file_path == reader and vulnerable.line_number
    # below the record's own floor: still reported, for the records that tag has
    (below,) = _obot(run_scan(CVES / fixture / "below-floor").findings)
    assert CSRF in below.evidence and cve not in below.evidence
    assert not _obot(run_scan(CVES / fixture / "negative").findings)


def test_the_limitation_pair() -> None:
    pair = HERE / "fixtures" / "limitations" / OBOT_PIN
    assert _obot(run_scan(pair / "positive").findings)
    assert not _obot(run_scan(pair / "blind_spot").findings)
    assert "main-20261113" in (pair / "blind_spot" / "docker-compose.yml").read_text(encoding="utf-8")


# The group f section's CRITICAL Obot rule: a fourth record fixed in v0.28.2, which cannot join this
# HIGH rule because it is CRITICAL (tests/test_cve_batch_2026_12_08_f.py).
OBOT_CRITICAL_SAME_FIX = "AAK-MCP-OBOT-CVE-2026-145654-001"


def test_the_three_fixes_share_one_floor_with_no_other_obot_rule() -> None:
    """The older Obot rules are fixed in v0.25.0, v0.26.2 and v0.27.0, other flaws. The one other
    rule fixed in v0.28.2 is the CRITICAL rule of a later section, for a fourth record."""
    floors = {p.floor for p in container_image_pins._PINS
              if p.image == OBOT_IMAGE and p.rule_id not in (OBOT_PIN, OBOT_CRITICAL_SAME_FIX)}
    assert max(floors) < (0, 28, 2)
    assert {p.floor for p in container_image_pins._PINS if p.rule_id == OBOT_CRITICAL_SAME_FIX} == {(0, 28, 2)}
    for cve in RECORDS:
        assert [r for r, rule in RULES.items() if cve in rule.cve_references] == [OBOT_PIN]


# ---- the advisory feed ----------------------------------------------------------------------


def test_the_bundle_s_lane_admits_the_module() -> None:
    """Obot's Go module joined AGENT_PACKAGES on 26 December 2026, so a bundle built with NVD's records keeps
    both; until then it held neither, and a go.mod was reported only after `aak update`."""
    spec = importlib.util.spec_from_file_location("refresh_1208_e", REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.bundle_lane("Go", MODULE) == "AGENT_PACKAGES"


def test_aak_update_keeps_nvd_s_entries() -> None:
    written = _update()
    assert written.nvd == 2 and written.nvd_twins == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted(e["id"] for e in cached["nvd"]) == sorted(RECORDS)


@pytest.mark.parametrize(("version", "expected"), [
    ("v0.7.1", {}),
    ("v0.8.0", {SIGN_IN: Severity.HIGH}),
    ("v0.11.0", {SIGN_IN: Severity.HIGH}),
    ("v0.12.0", {SIGN_IN: Severity.HIGH, TEMPLATE: Severity.MEDIUM}),
    ("v0.28.1", {SIGN_IN: Severity.HIGH, TEMPLATE: Severity.MEDIUM}),
    ("v0.28.2", {}),
])
def test_the_feed_reports_a_go_mod_after_aak_update(tmp_path: Path, version: str,
                                                    expected: dict[str, Severity]) -> None:
    _update()
    assert _feed(run_scan(_gomod(tmp_path, version)).findings) == expected


def test_the_image_rule_and_the_feed_do_not_report_one_line_twice() -> None:
    """The feed reads no image tag, so the rule's line carries the rule alone."""
    _update()
    for fixture in ("cve-2026-145653-obot", "cve-2026-145652-obot"):
        findings = run_scan(CVES / fixture / "vulnerable").findings
        assert _obot(findings) and not _feed(findings)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_e", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_neither_record(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_both(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 2 records the watcher has not filed, "
                      r"two Obot records joined")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 group e section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert f"Joins `{OBOT_PIN}` (HIGH)" in rows[0]
    assert "out of scope" not in rows[0].lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


def test_the_records_share_one_heading() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {SIGN_IN} and {TEMPLATE} (not filed): joined to the Obot rule"]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    CVE-2026-145651 is the joined rule's own record, ledgered in the group b section."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {*ISSUES, CSRF, SIGN_IN_GHSA, TEMPLATE_GHSA}


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): 2 records the watcher has not filed, two Obot records joined to one rule, "
        "no new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {OBOT_PIN}


# The 2026-12-08 group f section, an Obot record with a CRITICAL rule of its own, and the 2026-12-09
# sections, isaacgounton's sqlite-mcp-server out of scope and group a's NocoDB and fast-mcp-telegram
# pins, came later and sit above this one.
_GROUP_F = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed, "
                      r"an Obot record pinned by a CRITICAL rule")
_LATER_1209 = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 1 record the watcher has not filed, "
                         r"isaacgounton's sqlite-mcp-server out of scope")
# So does the 2026-12-09 group b section (tests/test_cve_batch_2026_12_09_b.py).
_LATER_1209_B = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 6 records the watcher has not "
                           r"filed and 4 re-judged, flyto-core's joined to its two rules")
# And group a's (tests/test_cve_batch_2026_12_09_a.py).
_LATER_1209_A = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed "
                            r"and one it filed as #358, NocoDB's two MCP records")
# And the 2026-12-10 section (tests/test_cve_batch_2026_12_10.py).
_LATER_1210 = re.compile(r"\n## 2026-12-10 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1389 "
                         r"to #1393 and 17 the watcher has not filed")
# And the 2026-12-10 (b) section (tests/test_cve_batch_2026_12_10_b.py).
_LATER_1210_B = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has "
                           r"not filed")
# And the 2026-12-11 LM Studio section (tests/test_host_versions.py).
_LATER_1211 = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): LM Studio's two records")
# And the 2026-12-11 CVE batch section (tests/test_cve_batch_2026_12_11.py).
_LATER_1211_B = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records filed as #1404 "
                           r"to #1406")
# And the 2026-12-12 section, five issues filed after the 2026-12-11 rulings (tests/test_cve_batch_2026_12_12.py).
_LATER_1212 = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records")
# Every later 2026-12-12 section, whatever it holds (the KEV one, tests/test_known_vulns_kev.py).
_LATER_1212_ANY = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
_LATER_1213 = re.compile(r"\n## 2026-12-13 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
_LATER_1214 = re.compile(r"\n## 2026-12-14 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
# Every section dated 2026-12-15 or later, so a later day's batch needs no new pattern here.
_LATER_1215 = re.compile(r"\n## (?:2026-12-(?:1[5-9]|2\d|3[01])|20(?:2[7-9]|[3-9]\d)-\d{2}-\d{2}) \(")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """At the top but for the later group f and 2026-12-09 sections, which sit directly above it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    starts = [m.start() for m in re.finditer(r"\n## \d{4}-\d{2}-\d{2} ", text)
              if not any(later.match(text, m.start())
                         for later in (_GROUP_F, _LATER_1209, _LATER_1209_B, _LATER_1209_A, _LATER_1210,
                                       _LATER_1210_B, _LATER_1211, _LATER_1211_B, _LATER_1212, _LATER_1212_ANY, _LATER_1213,
                                       _LATER_1214, _LATER_1215))]
    assert match and starts and match.start() == starts[0]


def test_the_latency_page_reads_both_shipped() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_e", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert shipped[cve][0].isoformat() == "2026-12-08" and cve not in out_of_scope
    # the joined rule's own record keeps the release that shipped it
    assert shipped[CSRF] == (shipped[CSRF][0], "v0.7.1")


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.1]")
    for name in (OBOT_PIN, SIGN_IN, TEMPLATE):
        assert unreleased < text.index(name) < released
