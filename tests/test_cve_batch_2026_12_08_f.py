"""2026-12-08, group f: three records the CVE watcher had not filed.

* CVE-2026-145654 (Obot, image): a signed-in user who renamed themself to `anonymous` passed the
  access check for MCP connections and reached any MCP server whose ID they knew. From v0.21.1,
  fixed in v0.28.2, the release AAK-MCP-OBOT-CVE-2026-145651-001 (HIGH) carries. The record is
  CRITICAL, and `container_image_pins` may not change a finding's severity, so it gets a CRITICAL
  rule of its own, AAK-MCP-OBOT-CVE-2026-145654-001, rather than joining the HIGH one.
* CVE-2026-145660 (BaaRai ARTEX): an application shipped as GitHub release binaries, with no
  registry package and no image of an affected release. Out of scope.
* CVE-2026-129345 (beam_mcp): an Elixir library on Hex, which AAK does not read. Out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-08. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, malicious_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

RENAME, ARTEX, BEAM = "CVE-2026-145654", "CVE-2026-145660", "CVE-2026-129345"
RENAME_GHSA, ARTEX_GHSA, BEAM_GHSA = "GHSA-cp2w-pc8v-r54p", "GHSA-wmcc-wqq5-h7m8", "GHSA-vxq8-2jq2-2rg3"
# The earlier /mcp-connect bypass whose fix, in v0.21.1, brought the pass-through in.
EARLIER_GHSA = "GHSA-vw82-7fv8-r6gp"
RENAME_RULE = "AAK-MCP-OBOT-CVE-2026-145654-001"
# The HIGH Obot rule fixed in the same v0.28.2; its id carries CVE-2026-145651.
SAME_FIX_RULE = "AAK-MCP-OBOT-CVE-2026-145651-001"
SAME_FIX_CVE = "CVE-2026-145651"
OBOT_IMAGE = "ghcr.io/obot-platform/obot"
MODULE = "github.com/obot-platform/obot"

# record -> the issue the watcher filed it under; all three were disposed before filing.
ISSUES: dict[str, str] = {RENAME: "not filed", ARTEX: "not filed", BEAM: "not filed"}
OUT_OF_SCOPE = (ARTEX, BEAM)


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


def _mine(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule_id == RENAME_RULE]


def _tag_findings(root: Path, ref: str) -> list[Finding]:
    _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")
    return container_image_pins.scan(root)[0]


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading NVD's three records; OSV holds
    the two with a package only under their CVE ids with git ranges, or under Hex, neither of which
    the feed reads."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _gomod(root: Path, version: str) -> Path:
    return _write(root, "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire {MODULE} {version}\n")


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (RENAME, "disclosure@vulncheck.com",
     "Obot from 0.21.1 before 0.28.2 contains an authorization bypass vulnerability"),
    (ARTEX, "disclosure@vulncheck.com",
     "BaaRai ARTEX before 0.7.0 contains a server-side request forgery vulnerability in the legacy MCP SSE client"),
    (BEAM, "6b3ad84c-e1a6-4bf7-a703-f496b71e49db",
     "Allocation of Resources Without Limits or Throttling vulnerability in BeamMCP.Schema"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "band", "cwes"), [
    (RENAME, "cvssMetricV31", 9.6, "CRITICAL", ["CWE-863"]),
    (ARTEX, "cvssMetricV31", 5.3, "MEDIUM", ["CWE-201"]),
    (BEAM, "cvssMetricV40", 6.0, "MEDIUM", ["CWE-770"]),
])
def test_the_score_the_ledger_states(cve: str, metric: str, score: float, band: str, cwes: list[str]) -> None:
    (scored,) = _nvd(cve)["cve"]["metrics"][metric]
    assert (scored["cvssData"]["baseScore"], scored["cvssData"]["baseSeverity"]) == (score, band)
    assert [d["value"] for w in _nvd(cve)["cve"]["weaknesses"] for d in w["description"]] == cwes


def test_beam_mcp_has_a_cvss_4_score_alone() -> None:
    metrics = _nvd(BEAM)["cve"]["metrics"]
    assert [key for key in metrics if key.startswith("cvssMetric")] == ["cvssMetricV40"]


@pytest.mark.parametrize(("cve", "url"), [
    (RENAME, f"https://github.com/obot-platform/obot/security/advisories/{RENAME_GHSA}"),
    (ARTEX, f"https://github.com/BaaRai/ARTEX/security/advisories/{ARTEX_GHSA}"),
    (BEAM, f"https://github.com/ScriptKittyOS/beam_mcp/security/advisories/{BEAM_GHSA}"),
])
def test_records_cite_the_vendor_advisory(cve: str, url: str) -> None:
    assert url in [r["url"] for r in _nvd(cve)["cve"]["references"]]


def test_which_package_each_record_names() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(RENAME), package_map) == [("Go", MODULE, "packageURL")]
    # ARTEX: a vendor and product, no packageURL or registry; beam_mcp: `pkg:hex`, which is dropped.
    assert nvd_feed.record_packages(_nvd(ARTEX), package_map) == []
    assert nvd_feed.record_packages(_nvd(BEAM), package_map) == []


def test_the_record_cna_data() -> None:
    (rename,) = _nvd(RENAME)["cve"]["affected"][0]["affectedData"]
    assert rename["packageURL"] == f"pkg:golang/{MODULE}"
    (artex,) = _nvd(ARTEX)["cve"]["affected"][0]["affectedData"]
    assert (artex["vendor"], artex["product"]) == ("BaaRai", "ARTEX")
    assert "packageURL" not in artex and "collectionURL" not in artex
    beam = _nvd(BEAM)["cve"]["affected"][0]["affectedData"]
    assert [(d["packageURL"], d["collectionURL"]) for d in beam] == [
        ("pkg:hex/beam_mcp", "https://repo.hex.pm"), ("pkg:github/scriptkittyos/beam_mcp", "https://github.com")]


def test_the_record_ranges() -> None:
    assert [(e["name"], e["ranges"]) for e in _entries(RENAME)] == [
        (MODULE, [{"introduced": "0.21.1", "fixed": "0.28.2"}])]
    assert _entries(ARTEX) == [] and _entries(BEAM) == []


# ---- CVE-2026-145654: the new rule ----------------------------------------------------------


def test_the_new_rule() -> None:
    rule = RULES[RENAME_RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.cve_references == [RENAME]
    assert rule.owasp_mcp_references == ["MCP07:2025", "MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI03", "ASI04"]
    assert rule.aicm_references == ["IAM-01", "IAM-05", "STA-08"]
    assert "<" not in rule.title and ">" not in rule.title
    assert "from v0.21.1 below v0.28.2" in rule.title
    for text in (RENAME, RENAME_GHSA, "CVSS 3.1 9.6", "CWE-863", "`checkMCPID`", "at v0.21.0",
                 "from v0.21.1-rc1", "6002b2d3", "66954c47", "v0.28.2-rc1", "neither in v0.28.1"):
        assert text in rule.description
    assert "v0.28.2 or later" in rule.remediation


def test_the_limitations() -> None:
    limitations = RULES[RENAME_RULE].limitations
    for text in ("v0.21.1-rc1 already has the pass-through", "v0.21.0-rc1 and v0.21.0-rc2 do not",
                 "Tags below v0.21.1 are not reported", "the v0.29.1 digest on 2026-12-08",
                 "`main-20261113` was built before the fix merged", "this record is CRITICAL",
                 "AAK-KNOWN-VULN-001 reports a go.mod that requires it from v0.21.1 below v0.28.2"):
        assert text in limitations
    assert limitations.endswith(IMAGE_ENDING) and limitations.startswith("Reads image references only")


def test_one_image_row() -> None:
    rows = [(p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id == RENAME_RULE]
    assert rows == [(OBOT_IMAGE, (0, 28, 2), (0, 21, 1), (RENAME,), False, None)]


def test_an_image_rule_is_not_a_pin_table_fix() -> None:
    assert RENAME_RULE not in PIN_TABLE_FIXABLE


# Every GHCR tag shape around the bounds; GHCR has no two-part tags here, but a Helm value may.
@pytest.mark.parametrize(("tag", "fires"), [
    ("v0.20.3", False),
    ("0.20", False),
    ("v0.21.0-rc1", False),     # reads as v0.21.0: no pass-through
    ("v0.21.0-rc2", False),
    ("v0.21.0", False),         # checkMCPID matches no username
    ("v0.21.1-rc1", True),      # reads as v0.21.1: the pass-through is already there
    ("v0.21.1-rc3", True),
    ("v0.21.1", True),
    ("0.21", True),             # the line's newest patch is v0.21.1
    ("v0.22.0-alpha1", True),
    ("v0.24.2", True),
    ("v0.25.0", True),          # above the oldest Obot rule's CRITICAL range
    ("v0.28.0-alpha3", True),
    ("v0.28.1-rc2", True),
    ("v0.28.1", True),          # the last release before the fix
    ("0.28", False),            # the line's newest patch is fixed
    ("v0.28.2-rc1", False),     # the v0.28.2 commit: both fixes
    ("v0.28.2", False),
    ("v0.29.0", False),
    ("v0.29.1", False),
    ("latest", False),          # the v0.29.1 digest on 2026-12-08
    ("main", False),
    ("main-20261113", False),   # built before the fix, but states no version
])
def test_obot_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    found = _mine(_tag_findings(tmp_path, f"{OBOT_IMAGE}:{tag}"))
    assert len(found) == (1 if fires else 0)
    if fires:
        assert found[0].severity is Severity.CRITICAL and RENAME in found[0].evidence


def test_untagged_and_the_enterprise_image_are_quiet(tmp_path: Path) -> None:
    assert not _mine(_tag_findings(tmp_path / "a", OBOT_IMAGE))
    assert not _mine(_tag_findings(tmp_path / "b", "ghcr.io/obot-platform/obot-enterprise:v0.28.1"))


def test_evidence_names_the_range() -> None:
    found = _mine(run_scan(CVES / "cve-2026-145654-obot" / "vulnerable").findings)
    assert [f.evidence for f in found] == [
        "`ghcr.io/obot-platform/obot:v0.21.1` in docker-compose.yml: Obot from v0.21.1 below v0.28.2 "
        f"({RENAME}). Fixed in v0.28.2."]


def test_fixture_set() -> None:
    root = CVES / "cve-2026-145654-obot"
    (vulnerable,) = _mine(run_scan(root / "vulnerable").findings)
    assert vulnerable.severity is Severity.CRITICAL
    assert vulnerable.file_path == "docker-compose.yml" and vulnerable.line_number == 5
    # Below the floor: this rule is quiet, the older Obot rules report v0.21.0 for their flaws.
    below = run_scan(root / "below-floor").findings
    assert not _mine(below)
    assert SAME_FIX_RULE in {f.rule_id for f in below}
    negative = run_scan(root / "negative").findings
    assert not [f for f in negative if f.rule_id.startswith("AAK-MCP-OBOT-")]


def test_the_limitation_pair() -> None:
    pair = HERE / "fixtures" / "limitations" / RENAME_RULE
    assert _mine(run_scan(pair / "positive").findings)
    assert not _mine(run_scan(pair / "blind_spot").findings)
    assert "main-20261113" in (pair / "blind_spot" / "docker-compose.yml").read_text(encoding="utf-8")


def _override_modules() -> set[str]:
    tree = ast.parse((HERE / "test_findings_match_registry.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "SEVERITY_OVERRIDE_MODULES" for t in node.targets):
            return set(ast.literal_eval(node.value))
    raise AssertionError("SEVERITY_OVERRIDE_MODULES not found")


def test_why_the_record_has_its_own_rule() -> None:
    """The same fix release as the HIGH Obot rule, but a CRITICAL record: the image module may not
    change a finding's severity, so a band of its own inside the HIGH rule is not possible."""
    assert "container_image_pins.py" not in _override_modules()
    same_fix = [p for p in container_image_pins._PINS if p.rule_id == SAME_FIX_RULE]
    assert max(p.floor for p in same_fix) == (0, 28, 2) and RULES[SAME_FIX_RULE].severity is Severity.HIGH
    assert RENAME not in RULES[SAME_FIX_RULE].cve_references
    assert [r for r, rule in RULES.items() if RENAME in rule.cve_references] == [RENAME_RULE]
    assert "from v0.21.1 the CRITICAL Obot rule for a fourth record fixed in v0.28.2" in (
        RULES[SAME_FIX_RULE].limitations)


@pytest.mark.parametrize(("tag", "rules"), [
    ("v0.21.0", {SAME_FIX_RULE}),
    ("v0.21.1", {SAME_FIX_RULE, RENAME_RULE}),
    ("v0.28.1", {SAME_FIX_RULE, RENAME_RULE}),
    ("v0.28.2", set()),
])
def test_the_two_rules_of_the_v0_28_2_fix(tmp_path: Path, tag: str, rules: set[str]) -> None:
    found = [f for f in _tag_findings(tmp_path, f"{OBOT_IMAGE}:{tag}") if f.rule_id in (SAME_FIX_RULE, RENAME_RULE)]
    assert sorted(f.rule_id for f in found) == sorted(rules)
    assert {f.rule_id: f.severity for f in found} == {
        r: (Severity.CRITICAL if r == RENAME_RULE else Severity.HIGH) for r in rules}


# ---- the advisory feed ----------------------------------------------------------------------


def test_the_bundled_feed_holds_neither_of_the_other_two() -> None:
    """Obot's Go module joined the bundle's lane on 26 December 2026, so the bundle can carry its record; Artex's
    and Beam's name nothing it reads."""
    bundled = (REPO / "agent_audit_kit" / "data" / "advisories.json").read_text(encoding="utf-8")
    for text in (*(cve for cve in ISSUES if cve != RENAME), ARTEX_GHSA, BEAM_GHSA):
        assert text not in bundled


def test_aak_update_keeps_one_nvd_entry() -> None:
    written = _update()
    assert written.nvd == 1 and written.nvd_twins == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert [e["id"] for e in cached["nvd"]] == [RENAME]


@pytest.mark.parametrize(("version", "expected"), [
    ("v0.21.0", {}),
    ("v0.21.1", {RENAME: Severity.CRITICAL}),
    ("v0.25.0", {RENAME: Severity.CRITICAL}),
    ("v0.28.1", {RENAME: Severity.CRITICAL}),
    ("v0.28.2", {}),
])
def test_the_feed_reports_a_go_mod_after_aak_update(tmp_path: Path, version: str,
                                                    expected: dict[str, Severity]) -> None:
    _update()
    assert _feed(run_scan(_gomod(tmp_path, version)).findings) == expected


def test_the_image_rule_and_the_feed_do_not_report_one_line_twice() -> None:
    """The feed reads no image tag, so the rule's line carries the rule alone."""
    _update()
    findings = run_scan(CVES / "cve-2026-145654-obot" / "vulnerable").findings
    assert _mine(findings) and not _feed(findings)


def test_hex_is_read_nowhere() -> None:
    """beam_mcp: no reader names a Mix file, and neither feed covers Hex."""
    assert "Hex" not in malicious_feed.ECOSYSTEMS and "Hex" not in advisory_feed.ADVISORY_ECOSYSTEMS
    for path in sorted((REPO / "agent_audit_kit").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "mix.lock" not in text and "mix.exs" not in text, path


@pytest.mark.parametrize("cve", OUT_OF_SCOPE)
def test_no_rule_names_an_out_of_scope_record(cve: str) -> None:
    assert not [r for r, rule in RULES.items() if cve in rule.cve_references]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_f", REPO / "scripts" / "cve_watcher.py")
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


def test_the_watcher_files_none_of_the_three(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_three(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section (and the 2026-12-11 CVE batch, which
    cites CVE-2026-145660 as the precedent for a later ARTEX record) cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, _LATER_1211_B):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed, "
                      r"an Obot record pinned by a CRITICAL rule")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 group f section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    if cve == RENAME:
        assert f"**New image pin** `{RENAME_RULE}` (CRITICAL)" in rows[0]
        assert "out of scope" not in rows[0].lower()
    else:
        assert "**Out of scope**, non-pinnable" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {RENAME} (not filed): new image pin 2026-12-08",
                        f"### {ARTEX} and {BEAM} (not filed): out of scope"]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    CVE-2026-145651 is the id inside the HIGH Obot rule's name, ledgered in the group b section,
    and GHSA-vw82-7fv8-r6gp the earlier Obot advisory, ledgered with its record."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {*ISSUES, RENAME_GHSA, ARTEX_GHSA, BEAM_GHSA, EARLIER_GHSA, SAME_FIX_CVE}


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): 3 records the watcher has not filed, an Obot record pinned by a CRITICAL "
        "rule of its own, ARTEX and beam_mcp out of scope, 1 new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {RENAME_RULE}


# The 2026-12-09 sections, isaacgounton's sqlite-mcp-server out of scope, group b's six
# flyto-core records and four re-judged, and group a's NocoDB and fast-mcp-telegram pins, came
# later and sit above this one (tests/test_cve_batch_2026_12_09.py, tests/test_cve_batch_2026_12_09_b.py
# and tests/test_cve_batch_2026_12_09_a.py).
_LATER_1209 = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 1 record the watcher has not filed, "
                         r"isaacgounton's sqlite-mcp-server out of scope")
_LATER_1209_B = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 6 records the watcher has not "
                           r"filed and 4 re-judged, flyto-core's joined to its two rules")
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
    """At the top but for the later 2026-12-09, 2026-12-10 and 2026-12-11 sections, which sit directly
    above it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    starts = [m.start() for m in re.finditer(r"\n## \d{4}-\d{2}-\d{2} ", text)
              if not any(later.match(text, m.start()) for later in (_LATER_1209, _LATER_1209_B, _LATER_1209_A,
                                                                 _LATER_1210, _LATER_1210_B, _LATER_1211, _LATER_1211_B,
                                                                 _LATER_1212, _LATER_1212_ANY, _LATER_1213,
                                       _LATER_1214, _LATER_1215))]
    assert match and starts and match.start() == starts[0]


def test_the_latency_page_reads_one_shipped_and_two_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_f", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert shipped[RENAME][0].isoformat() == "2026-12-08" and RENAME not in out_of_scope
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.1]")
    assert unreleased < text.index(RENAME_RULE) < released
