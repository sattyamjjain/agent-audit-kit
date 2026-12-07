"""2026-12-04 dispositions: #1310 to #1314, the watcher's issues of 4 Dec.

Five new rules. Three for Langflow from IBM bulletin 7297616, PyPI `langflow` from 1.0.0 below
1.13.1, beside the three of 2026-12-03 and the CRITICAL 1.13.0 row: an AST filter bypass out of
the in-process sandbox (CVE-2026-115550, #1310), Global Imports importing any module in the
server process (CVE-2026-115555, #1311) and an MCP tool call that builds the stored flow before
the administrator-only check (CVE-2026-128867, #1314). The CKAN MCP Server's `sparql_query`,
which followed a redirect to an internal address (CVE-2026-76812, #1312), from 0.4.66, where the
tool arrives, below 0.4.112, the first published release with the fix the advisory dates to the
unpublished 0.4.110. PDF Reader MCP's `read_pdf` URL source (CVE-2026-75519, #1313), below 2.4.1
on `@sylphx/pdf-reader-mcp` and every release of `@sylphlab/pdf-reader-mcp`, the first scope.
Ranges were read at Langflow's release tags and in the npm tarballs; NVD's records are saved
unedited under tests/fixtures/nvd_cna, and `CHANGELOG.cves.md` holds the reasoning. Nothing here
touches the network.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07

HERE = Path(__file__).parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = HERE.parent / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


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


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _cache(*cves: str) -> None:
    """The advisory feed `aak update` would cache after reading these records (HOME is per test)."""
    entries = [e for cve in cves for e in _entries(cve)]
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "t", "source": "test", "entries": [],
        "nvd": [e for e in entries if e["ecosystem"] != advisory_feed.LAUNCH],
        "launch": [e for e in entries if e["ecosystem"] == advisory_feed.LAUNCH],
    }), encoding="utf-8")


def _known(root: Path, cve: str) -> list[Finding]:
    return [f for f in run_scan(root).findings if f.rule_id == KNOWN and cve in f.evidence]


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


LF_SANDBOX, LF_IMPORTS, LF_TOOLCALL = "CVE-2026-115550", "CVE-2026-115555", "CVE-2026-128867"
CKAN, PDF = "CVE-2026-76812", "CVE-2026-75519"

LF_SANDBOX_PIN = "AAK-LANGFLOW-CVE-2026-115550-001"
LF_IMPORTS_PIN = "AAK-LANGFLOW-CVE-2026-115555-001"
LF_TOOLCALL_PIN = "AAK-MCP-LANGFLOW-CVE-2026-128867-001"
CKAN_PIN = "AAK-MCP-CKAN-CVE-2026-76812-001"
PDF_PIN = "AAK-MCP-PDFREADER-CVE-2026-75519-001"
LANGFLOW_PINS = (LF_SANDBOX_PIN, LF_IMPORTS_PIN, LF_TOOLCALL_PIN)

LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"
LF_1203 = ("AAK-MCP-LANGFLOW-CVE-2026-128877-001", "AAK-LANGFLOW-CVE-2026-127066-001",
           "AAK-MCP-LANGFLOW-CVE-2026-120628-001")
CKAN_OLD, CKAN_IPV6 = "AAK-MCP-CKAN-CVE-2026-73846-001", "AAK-MCP-CKAN-CVE-2026-92146-001"
PDF_APIKEY, PDF_REBIND = "AAK-MCP-PDFREADER-CVE-2026-62264-001", "AAK-MCP-PDFREADER-CVE-2026-138030-001"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    LF_SANDBOX_PIN: (LF_SANDBOX, Severity.CRITICAL, "cve-2026-115550-langflow", [], ["ASI04", "ASI05"]),
    LF_IMPORTS_PIN: (LF_IMPORTS, Severity.CRITICAL, "cve-2026-115555-langflow", [], ["ASI04", "ASI05"]),
    LF_TOOLCALL_PIN: (LF_TOOLCALL, Severity.HIGH, "cve-2026-128867-langflow",
                      ["MCP05:2025", "MCP02:2025", "MCP04:2025"], ["ASI03", "ASI04", "ASI05"]),
    CKAN_PIN: (CKAN, Severity.CRITICAL, "cve-2026-76812-ckan-mcp-server",
               ["MCP05:2025", "MCP07:2025", "MCP04:2025"], ["ASI02", "ASI03", "ASI04"]),
    PDF_PIN: (PDF, Severity.HIGH, "cve-2026-75519-pdf-reader-mcp", ["MCP05:2025", "MCP04:2025"],
              ["ASI02", "ASI04"]),
}

# issue -> (CVE, the rule its ledger row names)
ISSUES: dict[str, tuple[str, str]] = {
    "#1310": (LF_SANDBOX, LF_SANDBOX_PIN),
    "#1311": (LF_IMPORTS, LF_IMPORTS_PIN),
    "#1312": (CKAN, CKAN_PIN),
    "#1313": (PDF, PDF_PIN),
    "#1314": (LF_TOOLCALL, LF_TOOLCALL_PIN),
}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (LF_SANDBOX, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to execute "
                 "arbitrary code due to improper neutralization of special elements used in code ('code "
                 "injection') related to an in-process sandbox escape via AST filter bypass."),
    (LF_IMPORTS, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to execute "
                 "arbitrary code due to improper control of code generation during the import of arbitrary "
                 "Python modules."),
    (LF_TOOLCALL, "IBM Langflow OSS 1.0.0 through 1.13.0 Model Context Protocol (MCP) tool-call interface is "
                  "intended to let authenticated clients run saved flows as tools"),
    (CKAN, "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.110, on the "
           "project's shipped HTTP deployment"),
    (PDF, "anymd is a Model Context Protocol server for reading PDF documents. Prior to version 2.4.1, the "
          "read_pdf tool accepted URL sources with no SSRF or scheme validation."),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (LF_SANDBOX, "cvssMetricV31", 9.9, "CRITICAL"),
    (LF_IMPORTS, "cvssMetricV31", 9.9, "CRITICAL"),
    (LF_TOOLCALL, "cvssMetricV31", 8.8, "HIGH"),
    (CKAN, "cvssMetricV31", 9.3, "CRITICAL"),
    (PDF, "cvssMetricV40", 8.8, "HIGH"),        # the record has no CVSS 3.1 score
])
def test_scores_decide_each_band(cve: str, metric: str, score: float, severity: str) -> None:
    data = _nvd(cve)["cve"]["metrics"][metric][0]["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (score, severity)
    rule_id = next(r for c, r in ISSUES.values() if c == cve)
    assert RULES[rule_id].severity.name == severity


def test_the_pdf_record_has_no_cvss_3_score() -> None:
    assert "cvssMetricV31" not in _nvd(PDF)["cve"]["metrics"]


@pytest.mark.parametrize("cve", [LF_SANDBOX, LF_IMPORTS, LF_TOOLCALL])
def test_langflow_records_name_ibm_bulletin_7297616(cve: str) -> None:
    record = _nvd(cve)["cve"]
    assert [r["url"] for r in record["references"]] == ["https://www.ibm.com/support/pages/node/7297616"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("IBM", "Langflow OSS")
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": "1.13.0", "versionType": "semver",
                                 "status": "affected"}]


@pytest.mark.parametrize(("cve", "affected"), [
    (CKAN, {"vendor": "ondata", "product": "ckan-mcp-server", "versions": [{"version": "< 0.4.110", "status": "affected"}]}),
    (PDF, {"vendor": "SylphxAI", "product": "pdf-reader-mcp", "versions": [{"version": "< 2.4.1", "status": "affected"}]}),
])
def test_how_the_records_name_their_software(cve: str, affected: dict[str, Any]) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert {k: data[k] for k in affected} == affected and "packageURL" not in data


@pytest.mark.parametrize(("cve", "advisory"), [
    (CKAN, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-vmrr-v4xp-42cx"),
    (PDF, "https://github.com/SylphxAI/anymd/security/advisories/GHSA-34gp-w56h-r2mv"),
])
def test_github_records_cite_the_vendor_advisory(cve: str, advisory: str) -> None:
    assert advisory in [r["url"] for r in _nvd(cve)["cve"]["references"]]


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    """Since 2026-12-07 the CKAN rule also carries CVE-2026-76811 (#1351), the same check
    and the same fix."""
    cve, severity, _fixture, mcp, agentic = NEW[rule_id]
    rule = RULES[rule_id]
    joined = ["CVE-2026-76811"] if rule_id == CKAN_PIN else []
    assert rule.cve_references == [cve, *joined]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert "STA-08" in rule.aicm_references
    assert "2026-12-04" in rule.limitations
    assert len(rule.adversa_references) == 1
    assert ("Not an MCP surface." in rule.limitations) is (not mcp)


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, _severity, fixture, _mcp, _agentic = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg))
    assert rows == {
        LF_SANDBOX_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        LF_IMPORTS_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        LF_TOOLCALL_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        CKAN_PIN: [(("@aborruso/ckan-mcp-server",), (0, 4, 112), (0, 4, 66), (), True, "js", None)],
        PDF_PIN: [(("@sylphx/pdf-reader-mcp",), (2, 4, 1), None, (), True, "js", None),
                  (("@sylphlab/pdf-reader-mcp",), (2, 4, 1), None, (), False, "js", None)],
    }


def test_the_older_rows_stand() -> None:
    rows = {(p.rule_id, p.names): (p.floor, p.introduced, p.requires_version) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[(LF_OLD, ("langflow",))] == ((1, 13, 0), (1, 0, 0), False)
    for rule_id in LF_1203:
        assert rows[(rule_id, ("langflow",))] == ((1, 13, 1), (1, 0, 0), True)
    assert rows[(CKAN_OLD, ("@aborruso/ckan-mcp-server",))] == ((0, 4, 112), None, False)
    assert rows[(CKAN_IPV6, ("@aborruso/ckan-mcp-server",))] == ((0, 4, 119), None, True)
    assert rows[(PDF_APIKEY, ("@sylphx/pdf-reader-mcp",))] == ((3, 0, 1), (2, 2, 0), True)
    assert rows[(PDF_REBIND, ("@sylphx/pdf-reader-mcp",))] == ((3, 0, 15), (2, 4, 1), True)


@pytest.mark.parametrize(("issue", "cve"), sorted((i, c) for i, (c, _r) in ISSUES.items()))
def test_each_record_is_named_by_its_own_rule_alone(issue: str, cve: str) -> None:
    assert _names_cve(cve) == [ISSUES[issue][1]]


# ---- Langflow, CVE-2026-115550, CVE-2026-115555 and CVE-2026-128867 -------------------------


@pytest.mark.parametrize(("line", "new", "old"), [
    ("langflow==0.6.12", False, False),       # below IBM's range
    ("langflow==1.0.0", True, True),          # IBM's lower bound; PythonREPLTool imports any name
    ("langflow==1.12.5", True, True),         # the tool call instantiates components to map arguments
    ("langflow==1.12.6", True, True),         # 9652930d: mapped without instantiating, still IBM's range
    ("langflow==1.12.8", True, True),         # Global Imports still imports any name
    ("langflow==1.12.9", True, True),         # backports e533bf92, inside IBM's range
    ("langflow==1.12.10", True, True),
    ("langflow==1.13.0.dev47", True, False),  # a pre-release reads as 1.13.0
    ("langflow==1.13.0", True, False),        # passed the CRITICAL row, inside these records
    ("langflow==1.13.1rc0", False, False),    # a release candidate reads as 1.13.1
    ("langflow==1.13.1", False, False),       # IBM's fix
    ("langflow==1.13.5", False, False),       # `latest` on 2026-12-04
    ("langflow", False, True),                # the new rows need a version
    ("langflow>=1.13,<1.14", True, False),
    ("langflow>=1.13.1", False, False),
])
def test_langflow_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert {rule_id: rule_id in found for rule_id in LANGFLOW_PINS} == dict.fromkeys(LANGFLOW_PINS, new)
    assert (LF_OLD in found) is old
    assert {rule_id: rule_id in found for rule_id in LF_1203} == dict.fromkeys(LF_1203, new)


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_mcp(tmp_path / "b", "uvx", "langflow")))
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_uv_lock(tmp_path / "c", "langflow", "1.13.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_package_json(tmp_path / "d", "langflow", "1.5.1")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "e", "langflow-base==0.12.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "f", "lfx==1.12.0")))


@pytest.mark.parametrize("cve", [LF_SANDBOX, LF_IMPORTS, LF_TOOLCALL])
def test_langflow_records_map_to_pypi_through_the_package_map(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == [("PyPI", "langflow", "map")]
    (entry,) = _entries(cve)
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": "1.13.0"}]


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("0.6.12", False, False),
    ("1.13.0", True, False),     # each pin reports its own CVE on the line, so the feed stands down
    ("1.13.1", False, False),
])
def test_langflow_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    _cache(LF_SANDBOX, LF_IMPORTS, LF_TOOLCALL)
    root = _uv_lock(tmp_path, "langflow", version)
    found = _rule_ids(root)
    for cve, rule_id in ((LF_SANDBOX, LF_SANDBOX_PIN), (LF_IMPORTS, LF_IMPORTS_PIN), (LF_TOOLCALL, LF_TOOLCALL_PIN)):
        assert (rule_id in found) is pinned
        assert bool(_known(root, cve)) is fed


def test_the_tool_call_rule_states_the_code_reading() -> None:
    """The code puts the fix in 1.12.6 and 1.13.0; the rule follows IBM and says so."""
    rule = RULES[LF_TOOLCALL_PIN]
    assert "v1.12.6 and v1.13.0 build it without instantiating components (9652930d" in rule.description
    assert "The range is IBM's, not the code's" in rule.limitations
    assert "1.12.6 to 1.12.8 and 1.13.0 no longer instantiate components" in rule.limitations


def test_the_import_rule_names_the_fix_and_the_backport() -> None:
    description = RULES[LF_IMPORTS_PIN].description
    assert "e533bf92, Langflow PR 15945" in description and "v1.12.9, which backports it" in description
    assert "`math`, `json` and `statistics`" in description


def test_the_sandbox_rule_says_its_fix_was_not_traced() -> None:
    assert "the fix was not traced to one commit" in RULES[LF_SANDBOX_PIN].description
    assert "was not checked against the code" in RULES[LF_SANDBOX_PIN].limitations


# ---- CKAN MCP Server, CVE-2026-76812 ------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "old", "ipv6"), [
    ("0.3.1", False, True, True),       # no sparql_query
    ("0.4.65", False, True, True),      # the last release without it
    ("0.4.66", True, True, True),       # sparql_query arrives, HTTPS-only, no host check
    ("0.4.84", True, True, True),
    ("0.4.108", True, True, True),      # the first host checked, redirects still followed
    ("0.4.110", True, True, True),      # the advisory's fix, never published
    ("0.4.112", False, False, True),    # safeFetch checks every hop; the first published fix
    ("0.4.118", False, False, True),
    ("0.4.119", False, False, False),
    ("0.4.147", False, False, False),   # `latest` on 2026-12-04
    ("^0.4.108", True, True, True),
    ("*", False, True, False),          # the new row needs a version
])
def test_ckan_package_json(tmp_path: Path, version: str, new: bool, old: bool, ipv6: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@aborruso/ckan-mcp-server", version))
    assert (CKAN_PIN in found, CKAN_OLD in found, CKAN_IPV6 in found) == (new, old, ipv6)


def test_ckan_npx_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert CKAN_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@aborruso/ckan-mcp-server@0.4.108"))
    assert CKAN_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@aborruso/ckan-mcp-server"))
    assert CKAN_PIN not in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", "@aborruso/ckan-mcp-server@0.4.112"))
    assert CKAN_PIN in _pin_ids(_npm_lock(tmp_path / "d", "@aborruso/ckan-mcp-server", "0.4.108"))
    assert CKAN_PIN not in _pin_ids(_requirements(tmp_path / "e", "ckan-mcp-server==0.0.1"))


def test_ckan_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(CKAN), nvd_feed.load_package_map()) == []
    assert _entries(CKAN) == []


def test_ckan_rule_states_the_unpublished_fix() -> None:
    rule = RULES[CKAN_PIN]
    assert "npm and the git tags have no 0.4.109 to 0.4.111" in rule.description
    assert "releases below 0.4.66, which have no `sparql_query`, are not reported here" in rule.limitations


# ---- PDF Reader MCP, CVE-2026-75519 -------------------------------------------------------


@pytest.mark.parametrize(("name", "version", "new", "apikey", "rebind"), [
    ("@sylphx/pdf-reader-mcp", "1.0.0", True, False, False),     # the first release, URL passed as given
    ("@sylphx/pdf-reader-mcp", "2.1.0", True, False, False),
    ("@sylphx/pdf-reader-mcp", "2.2.0", True, True, False),      # the HTTP transport arrives
    ("@sylphx/pdf-reader-mcp", "2.3.1", True, True, False),
    ("@sylphx/pdf-reader-mcp", "2.4.0", True, True, False),      # refuses file://, checks no address
    ("@sylphx/pdf-reader-mcp", "2.4.1", False, True, True),      # the fix; 138030's range starts
    ("@sylphx/pdf-reader-mcp", "3.2.0", False, False, False),
    ("@sylphx/pdf-reader-mcp", "8.5.19", False, False, False),   # `latest`, an alias of @sylphx/anymd
    ("@sylphx/pdf-reader-mcp", "*", False, False, False),        # this name needs a version
    ("@sylphx/pdf-reader-mcp", "^2.0.0", True, True, True),     # the range admits 2.4.1 too
    ("@sylphlab/pdf-reader-mcp", "0.3.11", True, False, False),  # the first scope's first release
    ("@sylphlab/pdf-reader-mcp", "0.3.23", True, False, False),  # its newest and `latest`
    ("@sylphlab/pdf-reader-mcp", "*", True, False, False),       # every release is affected
    ("@sylphx/anymd", "7.0.0", False, False, False),             # first shipped after the fix
    ("anymd", "0.0.12", False, False, False),                    # npm's `anymd` is 1qh's
])
def test_pdf_package_json(tmp_path: Path, name: str, version: str, new: bool, apikey: bool, rebind: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, name, version))
    assert (PDF_PIN in found, PDF_APIKEY in found, PDF_REBIND in found) == (new, apikey, rebind)


def test_pdf_npx_launches_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert PDF_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@sylphx/pdf-reader-mcp@2.4.0"))
    assert PDF_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@sylphx/pdf-reader-mcp"))
    assert PDF_PIN in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", "@sylphlab/pdf-reader-mcp"))
    assert PDF_PIN in _pin_ids(_npm_lock(tmp_path / "d", "@sylphlab/pdf-reader-mcp", "0.3.23"))
    assert PDF_PIN not in _pin_ids(_requirements(tmp_path / "e", "pdf-reader-mcp==0.1.0"))


def test_pdf_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(PDF), nvd_feed.load_package_map()) == []
    assert _entries(PDF) == []


def test_the_rebinding_rule_points_at_the_new_rule() -> None:
    assert "(AAK-MCP-PDFREADER-CVE-2026-75519-001 does)" in RULES[PDF_REBIND].limitations


# ---- the ledger -----------------------------------------------------------------------------


# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): #1310 to #1314")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-04 section for #1310 to #1314 is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize("issue", sorted(ISSUES))
def test_every_issue_has_one_ledger_row(issue: str) -> None:
    cve, rule_id = ISSUES[issue]
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert f"`{rule_id}`" in rows[0] and "**New pin**" in rows[0]
    assert "out of scope" not in rows[0].lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(
        cve for cve, _rule in ISSUES.values())


@pytest.mark.parametrize("issue", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(issue: str) -> None:
    cve, _rule = ISSUES[issue]
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and issue in h]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-04 (LABEL): #1310 to #1314, three Langflow records of IBM's bulletin, the CKAN "
        "MCP Server and PDF Reader MCP, 5 new rules")
    assert len(NEW) == 5 and all(rule_id in RULES for rule_id in NEW)
    named = {rule_id for line in _ledger_section_rows() for rule_id in NEW if f"`{rule_id}`" in line}
    assert named == set(NEW)


def test_the_section_sits_above_the_2026_12_03_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-03 ")
