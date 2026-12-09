"""2026-12-08 batch, group a: eight records the CVE watcher had not filed.

* CVE-2026-145373, CVE-2026-77245, CVE-2026-145476 and CVE-2026-145477 (mcp-atlassian, PyPI):
  the four parts of GHSA-6rrj-86cw-gg9j, each fixed in 0.22.0 by b0417334, this rule's floor.
  They join AAK-MCP-ATLASSIAN-CVE-2026-73498-001 (HIGH).
* CVE-2026-142786 (Pydantic AI, PyPI): the UI adapters could run a tool call the client wrote.
  AAK-PYDANTICAI-CVE-2026-142786-001, MEDIUM, 2.27.0 below 2.58.0.
* CVE-2026-142788 (Pydantic AI, PyPI): a credential in an MCP server URL's last path segment
  reached the chat frontend. AAK-PYDANTICAI-CVE-2026-142788-001, MEDIUM, 2.57.0 below 2.60.0.
* CVE-2026-145884 (MCPHub, npm and image): a non-admin user's server entry was expanded
  against the hub's environment. AAK-MCP-MCPHUB-CVE-2026-145884-001, MEDIUM, 0.9.0 below 1.0.46.
* CVE-2026-145358 (markdownify-mcp, npm `mcp-markdownify-server`): unbounded URL fetches.
  AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001, MEDIUM, below 2.0.0.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-08 (IST). `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

ATL_SSRF, ATL_ICON, ATL_JQL, ATL_XSS = "CVE-2026-145373", "CVE-2026-77245", "CVE-2026-145476", "CVE-2026-145477"
ATLASSIAN = (ATL_SSRF, ATL_ICON, ATL_JQL, ATL_XSS)
UI_CALL, MCP_URL, MCPHUB, MARKDOWNIFY = "CVE-2026-142786", "CVE-2026-142788", "CVE-2026-145884", "CVE-2026-145358"

ATLASSIAN_PIN = "AAK-MCP-ATLASSIAN-CVE-2026-73498-001"
UI_CALL_PIN = "AAK-PYDANTICAI-CVE-2026-142786-001"
MCP_URL_PIN = "AAK-PYDANTICAI-CVE-2026-142788-001"
MCPHUB_PIN = "AAK-MCP-MCPHUB-CVE-2026-145884-001"
MARKDOWNIFY_PIN = "AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001"
PYDANTIC_OLD = "AAK-PYDANTICAI-CVE-2026-133505-001"
MCPHUB_CRITICAL = "AAK-MCP-MCPHUB-CVE-2026-79748-001"

MCPHUB_IMAGE = "samanhappy/mcphub"
ATLASSIAN_IMAGE = "ghcr.io/sooperset/mcp-atlassian"

# rule -> (CVE, fixture, OWASP MCP ids, OWASP Agentic ids, Adversa id)
NEW: dict[str, tuple[str, str, list[str], list[str], str]] = {
    UI_CALL_PIN: (UI_CALL, "cve-2026-142786-pydantic-ai", [], ["ASI02", "ASI04"], "ADV-SUPPLY-04"),
    MCP_URL_PIN: (MCP_URL, "cve-2026-142788-pydantic-ai", ["MCP01:2025", "MCP04:2025"], ["ASI03", "ASI04"],
                  "ADV-TOKEN-12"),
    MCPHUB_PIN: (MCPHUB, "cve-2026-145884-mcphub", ["MCP01:2025", "MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"],
                 "ADV-TOKEN-09"),
    MARKDOWNIFY_PIN: (MARKDOWNIFY, "cve-2026-145358-markdownify-mcp", ["MCP04:2025"], ["ASI02", "ASI04"],
                      "ADV-SUPPLY-08"),
}

# record -> the issue the watcher filed it under; every record here was disposed before filing.
ISSUES: dict[str, str] = {cve: "not filed" for cve in (*ATLASSIAN, UI_CALL, MCP_URL, MCPHUB, MARKDOWNIFY)}
FEED = (UI_CALL, MCP_URL, MCPHUB, MARKDOWNIFY)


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


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", line + "\n")


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {name: version}}, indent=2))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}, indent=2))


def _npm_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {name: version}}, f"node_modules/{name}": {"version": version}}}, indent=2))


def _uv_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "uv.lock", f'version = 1\n\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                  'source = { registry = "https://pypi.org/simple" }\n')


def _compose(root: Path, image: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {image}\n")


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading NVD's records of the four
    records that name a registry package; OSV holds none of them."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in FEED for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (ATL_SSRF, "security-advisories@github.com", "MCP Atlassian is a Model Context Protocol (MCP) server for "
     "Atlassian products (Confluence and Jira). Prior to version 0.22.0, attachment download/fetch tools"),
    (ATL_ICON, "security-advisories@github.com", "MCP Atlassian is a Model Context Protocol (MCP) server for "
     "Atlassian products (Confluence and Jira). Prior to version 0.22.0, the icon_url parameter"),
    (ATL_JQL, "security-advisories@github.com", "MCP Atlassian is a Model Context Protocol (MCP) server for "
     "Atlassian products (Confluence and Jira). Prior to version 0.22.0, Jira Query Language (JQL) strings"),
    (ATL_XSS, "security-advisories@github.com", "MCP Atlassian is a Model Context Protocol (MCP) server for "
     "Atlassian products (Confluence and Jira). Prior to version 0.22.0, content written to Confluence"),
    (UI_CALL, "7cec5f2f-3032-4006-8740-31f605ffab5f", "Pydantic AI's Vercel AI and AG-UI adapters can execute"),
    (MCP_URL, "7cec5f2f-3032-4006-8740-31f605ffab5f", "Pydantic AI's MCP capability can disclose credentials"),
    (MCPHUB, "cna@vuldb.com", "A vulnerability was detected in samanhappy MCPHub up to 1.0.45."),
    (MARKDOWNIFY, "disclosure@vulncheck.com", "markdownify-mcp before 2.0.0 contains an uncontrolled resource"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "band"), [
    (ATL_SSRF, "cvssMetricV40", 8.7, "HIGH"), (ATL_ICON, "cvssMetricV40", 8.7, "HIGH"),
    (ATL_JQL, "cvssMetricV40", 6.9, "MEDIUM"), (ATL_XSS, "cvssMetricV40", 6.9, "MEDIUM"),
    (UI_CALL, "cvssMetricV31", 5.4, "MEDIUM"), (MCP_URL, "cvssMetricV31", 6.5, "MEDIUM"),
    (MCPHUB, "cvssMetricV31", 4.3, "MEDIUM"), (MARKDOWNIFY, "cvssMetricV31", 6.5, "MEDIUM"),
])
def test_scores_decide_each_band(cve: str, metric: str, score: float, band: str) -> None:
    (data,) = [m["cvssData"] for m in _nvd(cve)["cve"]["metrics"][metric]]
    assert (data["baseScore"], data["baseSeverity"]) == (score, band)


@pytest.mark.parametrize("cve", ATLASSIAN)
def test_the_atlassian_records_have_only_a_cvss_4_score(cve: str) -> None:
    assert [k for k in _nvd(cve)["cve"]["metrics"] if k.startswith("cvssMetric")] == ["cvssMetricV40"]


@pytest.mark.parametrize(("cve", "reference"), [
    *[(cve, "https://github.com/sooperset/mcp-atlassian/commit/b041733473f95119dd539542a43c280737a8e460")
      for cve in ATLASSIAN],
    *[(cve, "https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-6rrj-86cw-gg9j") for cve in ATLASSIAN],
    (UI_CALL, "https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-5pfm-2g3g-gh85"),
    (MCP_URL, "https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-mgmv-r532-pg36"),
    (MCPHUB, "https://github.com/samanhappy/mcphub/commit/a5c224f90c8985b86b7f880a49268f86e998edbd"),
    (MCPHUB, "https://github.com/samanhappy/mcphub/security/advisories/GHSA-547h-r8jj-9wmc"),
    (MARKDOWNIFY, "https://github.com/zcaceres/markdownify-mcp/releases/tag/v2.0.0"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    *[(cve, []) for cve in ATLASSIAN],   # vendor and product only
    (UI_CALL, [("PyPI", "pydantic-ai", "collectionURL"), ("PyPI", "pydantic-ai-slim", "collectionURL")]),
    (MCP_URL, [("PyPI", "pydantic-ai", "collectionURL"), ("PyPI", "pydantic-ai-slim", "collectionURL")]),
    (MCPHUB, [("npm", "@samanhappy/mcphub", "map")]),
    (MARKDOWNIFY, [("npm", "mcp-markdownify-server", "packageURL")]),
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_record_ranges() -> None:
    for cve in ATLASSIAN:
        assert _entries(cve) == []
    assert [(e["name"], e["ranges"]) for e in _entries(UI_CALL)] == [
        ("pydantic-ai", [{"introduced": "2.27.0", "last_affected": "2.57.0"}]),
        ("pydantic-ai-slim", [{"introduced": "2.27.0", "last_affected": "2.57.0"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(MCP_URL)] == [
        ("pydantic-ai", [{"introduced": "2.57.0", "fixed": "2.60.0"}]),
        ("pydantic-ai-slim", [{"introduced": "2.57.0", "fixed": "2.60.0"}])]
    (hub,) = _entries(MCPHUB)
    assert hub["ranges"] == [] and sorted(hub["versions"]) == sorted(f"1.0.{n}" for n in range(46))
    assert [(e["name"], e["ranges"]) for e in _entries(MARKDOWNIFY)] == [
        ("mcp-markdownify-server", [{"introduced": "0", "fixed": "2.0.0"}])]


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, _fixture, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is Severity.MEDIUM
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references
    assert "2026-12-08" in rule.limitations
    assert "<" not in rule.title and ">" not in rule.title
    assert rule_id in PIN_TABLE_FIXABLE


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, fixture, *_ = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is Severity.MEDIUM
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows = {p.rule_id: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW}
    assert rows == {
        UI_CALL_PIN: (("pydantic-ai", "pydantic-ai-slim"), (2, 58, 0), (2, 27, 0), (), True, "py", None),
        MCP_URL_PIN: (("pydantic-ai", "pydantic-ai-slim"), (2, 60, 0), (2, 57, 0), (), True, "py", None),
        MCPHUB_PIN: (("@samanhappy/mcphub",), (1, 0, 46), (0, 9, 0), (), True, "js", None),
        MARKDOWNIFY_PIN: (("mcp-markdownify-server",), (2, 0, 0), None, (), True, "js", None),
    }
    assert len([p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW]) == 4
    images = [(p.rule_id, p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
              for p in container_image_pins._PINS if p.rule_id in NEW]
    assert images == [(MCPHUB_PIN, MCPHUB_IMAGE, (1, 0, 46), (0, 9, 0), (MCPHUB,), False, None)]


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    expected = {**{c: ATLASSIAN_PIN for c in ATLASSIAN}, UI_CALL: UI_CALL_PIN, MCP_URL: MCP_URL_PIN,
                MCPHUB: MCPHUB_PIN, MARKDOWNIFY: MARKDOWNIFY_PIN}[cve]
    assert _names_cve(cve) == [expected]


# ---- MCP Atlassian: four records join the CVE-2026-73498 rule ---------------------------------


def test_the_four_records_join_the_atlassian_rule() -> None:
    rule = RULES[ATLASSIAN_PIN]
    assert rule.cve_references[-4:] == list(ATLASSIAN)
    assert rule.cve_references[0] == "CVE-2026-73498"
    assert rule.severity is Severity.HIGH
    for cve in ATLASSIAN:
        assert cve in rule.description
    assert "GHSA-6rrj-86cw-gg9j" in rule.description and "(b0417334)" in rule.description
    assert "CVE-2026-145476 and CVE-2026-145477 are MEDIUM and are reported at this rule's HIGH" in rule.limitations
    assert "the rule takes 0.22.0 as fixed because the advisory does" in rule.limitations
    assert "AAK-KNOWN-VULN-001 reports none of them" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)


def test_the_atlassian_rows_do_not_move() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == ATLASSIAN_PIN]
    assert (row.names, row.floor, row.introduced) == (("mcp-atlassian",), (0, 22, 0), None)
    (image,) = [p for p in container_image_pins._PINS if p.rule_id == ATLASSIAN_PIN]
    assert (image.image, image.floor) == (ATLASSIAN_IMAGE, (0, 22, 0))


@pytest.mark.parametrize(("line", "fires"), [
    ("mcp-atlassian==0.21.0", True),
    ("mcp-atlassian==0.21.1", True),    # the last release before b0417334
    ("mcp-atlassian==0.22.0", False),   # b0417334
    ("mcp-atlassian==0.23.1", False),
])
def test_atlassian_pin_measures_the_shared_fix(tmp_path: Path, line: str, fires: bool) -> None:
    assert (ATLASSIAN_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


@pytest.mark.parametrize(("tag", "fires"), [("0.21.1", True), ("0.22.0", False)])
def test_atlassian_image_measures_the_shared_fix(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (ATLASSIAN_PIN in _image_ids(_compose(tmp_path, f"{ATLASSIAN_IMAGE}:{tag}"))) is fires


def test_the_atlassian_fixture_carries_the_joined_records() -> None:
    (finding,) = [f for f in run_scan(CVES / "cve-2026-73498-mcp-atlassian" / "vulnerable").findings
                  if f.rule_id == ATLASSIAN_PIN and f.file_path == "requirements.txt"]
    assert set(ATLASSIAN) <= set(finding.cve_references) and finding.severity is Severity.HIGH


# ---- Pydantic AI, CVE-2026-142786 and CVE-2026-142788 ----------------------------------------


@pytest.mark.parametrize(("line", "ui_call", "mcp_url"), [
    ("pydantic-ai==1.107.9", False, False),   # the 1.x line has neither
    ("pydantic-ai==2.26.0", False, False),    # no compaction drop yet
    ("pydantic-ai==2.27.0", True, False),     # the drop arrives after the strip
    ("pydantic-ai==2.56.0", True, False),     # no MCP Apps events yet
    ("pydantic-ai==2.57.0", True, True),      # both
    ("pydantic-ai==2.58.0", False, True),     # the strip runs last
    ("pydantic-ai-slim==2.59.0", False, True),   # still derives host-slug
    ("pydantic-ai-slim==2.60.0", False, False),  # hostname only
    ("pydantic-ai==2.79.0", False, False),    # `latest` on 2026-12-08
    ("pydantic-ai-slim[ag-ui,mcp]==2.57.0", True, True),
    ("pydantic-ai>=2.50,<2.70", True, True),
    ("pydantic-ai", False, False),            # a stated version required
])
def test_pydantic_requirements(tmp_path: Path, line: str, ui_call: bool, mcp_url: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (UI_CALL_PIN in found, MCP_URL_PIN in found) == (ui_call, mcp_url)


def test_pydantic_one_finding_per_file_for_both_names(tmp_path: Path) -> None:
    found = _pin_ids(_requirements(tmp_path, "pydantic-ai==2.57.0\npydantic-ai-slim==2.57.0"))
    assert found.count(UI_CALL_PIN) == 1 and found.count(MCP_URL_PIN) == 1


def test_pydantic_other_declarations(tmp_path: Path) -> None:
    assert UI_CALL_PIN in _pin_ids(_uv_lock(tmp_path / "a", "pydantic-ai-slim", "2.40.0"))
    assert MCP_URL_PIN in _pin_ids(_uv_lock(tmp_path / "b", "pydantic-ai-slim", "2.58.0"))
    assert UI_CALL_PIN not in _pin_ids(_package_json(tmp_path / "c", "pydantic-ai", "2.40.0"))  # npm: not PyPI's
    assert UI_CALL_PIN not in _pin_ids(_requirements(tmp_path / "d", "pydantic-ai-harness==2.40.0"))


def test_every_release_the_pydantic_pins_report_fires_the_older_rule_too(tmp_path: Path) -> None:
    for n, version in enumerate(("2.27.0", "2.57.0", "2.59.0")):
        assert PYDANTIC_OLD in _pin_ids(_requirements(tmp_path / str(n), f"pydantic-ai=={version}"))


# ---- MCPHub, CVE-2026-145884 ----------------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "critical"), [
    ("0.8.7", False, True),     # no owner on a server
    ("0.9.0", True, True),      # the adding user becomes the owner
    ("0.12.17", True, True),
    ("1.0.0", True, True),      # the record's list starts here
    ("1.0.45", True, True),     # the last release before the fix
    ("1.0.46", False, True),    # a5c224f9
    ("1.1.0", False, True),     # published after 1.0.46, carries the fix
    ("1.1.8", False, False),
    ("1.3.8", False, False),    # `latest` on 2026-12-08
    ("^1.0.40", True, True),
    ("*", False, True),         # the new row needs a version; the CRITICAL row does not
])
def test_mcphub_package_json(tmp_path: Path, version: str, new: bool, critical: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@samanhappy/mcphub", version))
    assert (MCPHUB_PIN in found, MCPHUB_CRITICAL in found) == (new, critical)


def test_mcphub_launches_and_lockfile(tmp_path: Path) -> None:
    assert MCPHUB_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@samanhappy/mcphub@1.0.40"))
    assert MCPHUB_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@samanhappy/mcphub"))
    assert MCPHUB_PIN in _pin_ids(_npm_lock(tmp_path / "c", "@samanhappy/mcphub", "1.0.20"))
    assert MCPHUB_PIN not in _pin_ids(_npm_lock(tmp_path / "d", "@samanhappy/mcphub", "1.0.46"))
    assert MCPHUB_PIN not in _pin_ids(_requirements(tmp_path / "e", "mcphub==0.1.11"))   # PyPI: another project
    assert MCPHUB_PIN not in _pin_ids(_package_json(tmp_path / "f", "mcphub", "1.0.20"))  # unscoped


@pytest.mark.parametrize(("tag", "fires"), [
    ("0.8.7", False),
    ("0.9.0", True),
    ("0.9.0-full", True),
    ("1.0.45", True),        # the last image before the fix
    ("1.0.45-full", True),
    ("0.12", True),          # a two-part tag whose whole line is inside the range
    ("1.0", False),          # floats over its line, which holds the fix
    ("1.0.46", False),
    ("1.0.46-full", False),
    ("1.1.0", False),
    ("latest", False),       # the 1.3.8 build on 2026-12-08
    ("latest-full", False),
    ("edge", False),
])
def test_mcphub_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (MCPHUB_PIN in _image_ids(_compose(tmp_path, f"{MCPHUB_IMAGE}:{tag}"))) is fires


def test_mcphub_image_other_references(tmp_path: Path) -> None:
    assert MCPHUB_PIN not in _image_ids(_compose(tmp_path / "a", MCPHUB_IMAGE))
    assert MCPHUB_PIN not in _image_ids(_compose(tmp_path / "b", f"docker.io/{MCPHUB_IMAGE}:1.0.45"))
    assert MCPHUB_PIN in _image_ids(_write(tmp_path / "c", "Dockerfile", f"FROM {MCPHUB_IMAGE}:1.0.30\n"))
    run = {"mcpServers": {"h": {"command": "docker", "args": ["run", "-i", f"{MCPHUB_IMAGE}:1.0.44"]}}}
    assert MCPHUB_PIN in _image_ids(_write(tmp_path / "d", ".mcp.json", json.dumps(run)))
    # The CRITICAL rule reads the image too since the 2026-12-08 follow-ups (group d), so a tag
    # this rule reports is reported at CRITICAL as well.
    assert MCPHUB_CRITICAL in _image_ids(_compose(tmp_path / "e", f"{MCPHUB_IMAGE}:1.0.45"))


def test_the_mcphub_rule_states_its_floor_below_the_record() -> None:
    limitations = RULES[MCPHUB_PIN].limitations
    assert "The record lists 1.0.0 to 1.0.45; 0.9.0 to 0.12.17 carry the same expansion" in limitations
    assert ("Every release it reports, npm package or image tag, also fires "
            "AAK-MCP-MCPHUB-CVE-2026-79748-001, the CRITICAL rule for other flaws.") in limitations


# ---- markdownify-mcp, CVE-2026-145358 -------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.0.1", True),     # fetch(url), then arrayBuffer()
    ("1.0.0", True),     # safeFetch, no timeout or limit
    ("1.0.4", True),
    ("1.1.0", True),     # the last release before the fix
    ("2.0.0", False),    # a timeout and a size cap; `latest` on 2026-12-08
    ("^1.0.0", True),
    ("*", False),        # a stated version required
])
def test_markdownify_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (MARKDOWNIFY_PIN in _pin_ids(_package_json(tmp_path, "mcp-markdownify-server", version))) is fires


def test_markdownify_launches_and_lockfile(tmp_path: Path) -> None:
    assert MARKDOWNIFY_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "mcp-markdownify-server@1.1.0"))
    assert MARKDOWNIFY_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "mcp-markdownify-server"))
    assert MARKDOWNIFY_PIN not in _pin_ids(_mcp(tmp_path / "c", "node", "/opt/markdownify-mcp/dist/index.js"))
    assert MARKDOWNIFY_PIN in _pin_ids(_npm_lock(tmp_path / "d", "mcp-markdownify-server", "1.0.4"))
    assert MARKDOWNIFY_PIN not in _pin_ids(_npm_lock(tmp_path / "e", "mcp-markdownify-server", "2.0.0"))
    assert MARKDOWNIFY_PIN not in _pin_ids(_requirements(tmp_path / "f", "mcp-markdownify-server==1.1.0"))


# ---- the advisory feed ----------------------------------------------------------------------


def _row(entry: dict[str, Any]) -> tuple[Any, ...]:
    return (entry["id"], entry["ecosystem"], entry["name"], json.dumps(entry["ranges"], sort_keys=True),
            tuple(entry["versions"]), tuple(entry["fixed"]), entry.get("severity"), entry.get("score"))


@pytest.mark.parametrize("cve", (*FEED, *ATLASSIAN))
def test_the_bundled_feed_carries_each_record_as_aak_update_writes_it(cve: str) -> None:
    """The feed a release ships holds each record as `aak update` writes it from NVD's saved record,
    so the stand-down tests below hold for a scan that never ran `aak update` too. The 2026-12-08
    feed held only the markdownify row; 0.7.2's refresh (2026-12-09) added the Pydantic AI and
    MCPHub rows NVD mapped on 2026-12-07, inside each pin's range. NVD maps no Atlassian record to
    a package, so neither writes one; should a later refresh add one, check it against the pin."""
    bundled = json.loads((REPO / "agent_audit_kit" / "data" / "advisories.json").read_text(encoding="utf-8"))
    shipped = sorted(_row(e) for e in bundled["nvd"] if e["id"] == cve)
    expected = sorted(_row(e) for e in _entries(cve)) if cve in FEED else []
    assert shipped == expected


def test_the_bundled_feed_carries_the_markdownify_record() -> None:
    bundled = json.loads((REPO / "agent_audit_kit" / "data" / "advisories.json").read_text(encoding="utf-8"))
    rows = [e for e in bundled["nvd"] if e["id"] == MARKDOWNIFY]
    assert [(e["ecosystem"], e["name"], e["ranges"]) for e in rows] == [
        ("npm", "mcp-markdownify-server", [{"introduced": "0", "fixed": "2.0.0"}])]


def test_the_bundled_feed_stands_down_where_the_markdownify_pin_reports(tmp_path: Path) -> None:
    findings = run_scan(_npm_lock(tmp_path, "mcp-markdownify-server", "1.1.0")).findings
    assert MARKDOWNIFY_PIN in {f.rule_id for f in findings}
    assert MARKDOWNIFY not in _feed(findings)


def test_aak_update_keeps_nvd_s_entries() -> None:
    written = _update()
    assert written.nvd == 6 and written.nvd_twins == 0   # both Pydantic records name two packages
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted({e["id"] for e in cached["nvd"]}) == sorted(FEED)


@pytest.mark.parametrize(("make", "cve", "pin"), [
    (lambda root: _uv_lock(root, "pydantic-ai-slim", "2.57.0"), UI_CALL, UI_CALL_PIN),
    (lambda root: _uv_lock(root, "pydantic-ai", "2.57.0"), MCP_URL, MCP_URL_PIN),
    (lambda root: _npm_lock(root, "@samanhappy/mcphub", "1.0.45"), MCPHUB, MCPHUB_PIN),
    (lambda root: _npm_lock(root, "mcp-markdownify-server", "1.1.0"), MARKDOWNIFY, MARKDOWNIFY_PIN),
])
def test_the_feed_stands_down_where_the_pin_reports(tmp_path: Path, make: Any, cve: str, pin: str) -> None:
    """After `aak update` the feed reports the record too; on the pin's line it stands down."""
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert pin in {f.rule_id for f in findings}
    assert cve not in _feed(findings)


@pytest.mark.parametrize(("make", "cve", "pin"), [
    (lambda root: _uv_lock(root, "pydantic-ai", "2.58.0"), MCP_URL, MCP_URL_PIN),
    (lambda root: _uv_lock(root, "pydantic-ai-slim", "2.30.0"), UI_CALL, UI_CALL_PIN),
    (lambda root: _npm_lock(root, "@samanhappy/mcphub", "1.0.0"), MCPHUB, MCPHUB_PIN),
    (lambda root: _npm_lock(root, "mcp-markdownify-server", "0.0.1"), MARKDOWNIFY, MARKDOWNIFY_PIN),
])
def test_the_feed_reports_a_record_when_its_pin_is_left_out(tmp_path: Path, make: Any, cve: str, pin: str) -> None:
    """Not vacuous: with the pin excluded, the feed reports the record on the same line."""
    _update()
    assert _feed(run_scan(make(tmp_path), exclude_rules=[pin]).findings).get(cve) is Severity.MEDIUM


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _uv_lock(root, "pydantic-ai", "2.26.0"), UI_CALL),
    (lambda root: _uv_lock(root, "pydantic-ai", "2.58.0"), UI_CALL),
    (lambda root: _uv_lock(root, "pydantic-ai", "2.56.0"), MCP_URL),
    (lambda root: _uv_lock(root, "pydantic-ai", "2.60.0"), MCP_URL),
    (lambda root: _npm_lock(root, "@samanhappy/mcphub", "1.0.46"), MCPHUB),
    (lambda root: _npm_lock(root, "@samanhappy/mcphub", "0.12.17"), MCPHUB),   # outside the record's list
    (lambda root: _npm_lock(root, "mcp-markdownify-server", "2.0.0"), MARKDOWNIFY),
])
def test_the_feed_is_silent_outside_the_record(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    assert cve not in _feed(run_scan(make(tmp_path)).findings)


def test_aak_update_adds_nothing_for_the_atlassian_records(tmp_path: Path) -> None:
    _update()
    assert not {cve for cve in ATLASSIAN if cve in _feed(run_scan(_uv_lock(tmp_path, "mcp-atlassian", "0.21.1")).findings)}


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_a", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # the cap would hold back all but five; this measures the dedup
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


def test_the_watcher_files_none_of_the_eight(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_eight(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 8 records the watcher has not filed, "
                      r"four MCP Atlassian records joined")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 group a section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert "out of scope" not in rows[0].lower()
    if cve in ATLASSIAN:
        assert f"Joins `{ATLASSIAN_PIN}` (HIGH): below 0.22.0" in rows[0]
    else:
        (rule_id,) = [r for r, spec in NEW.items() if spec[0] == cve]
        assert f"**New pin** `{rule_id}` (MEDIUM)" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if ISSUES[cve] != "not filed" else "(not filed)"
    assert [h for h in headings if cve in h and shown in h]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue,
    and an older section's own record would stop proving that section's dry run. The id inside
    the Atlassian rule's id counts too; it is ledgered in many sections."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, "CVE-2026-73498",
        "GHSA-6rrj-86cw-gg9j", "GHSA-5pfm-2g3g-gh85", "GHSA-mgmv-r532-pg36", "GHSA-547h-r8jj-9wmc",
    }
    sections = [s for s in re.split(r"\n(?=## )", LEDGER.read_text(encoding="utf-8")) if "CVE-2026-73498" in s]
    assert len(sections) >= 3


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): 8 records the watcher has not filed, four MCP Atlassian records joined to one "
        "rule, Pydantic AI, MCPHub and markdownify-mcp pinned, 4 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW, ATLASSIAN_PIN}


def test_the_latency_page_reads_eight_shipped() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_a", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert shipped[cve][0].isoformat() == "2026-12-08"
        assert cve not in out_of_scope


def test_the_section_sits_above_the_2026_12_07_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    first_1207 = re.search(r"\n## 2026-12-07 \(", text)
    assert match and first_1207 and match.start() < first_1207.start()


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.0]")
    for rule_id in (*NEW, *ATLASSIAN):
        assert unreleased < text.index(rule_id) < released
