"""2026-12-03 intake: agent and MCP records of 2 and 3 Dec, and Docker MCP Gateway's eight records.

Twelve new rules here. An image pin for joinly (CVE-2026-142487), whose server is on no package
registry. npm pins: gemini-mcp-tool (CVE-2026-142216, no fix), the CKAN MCP Server's IPv6 SSRF
gap (CVE-2026-92146), DBHub's LIKE-pattern backtracking (CVE-2026-142225, no fix, with an image
row), two for MCP Documentation Server's Web UI (CVE-2026-142221, CVE-2026-142222, no fix) and
n8n's Agents approval handler (CVE-2026-142024, the record's six releases). PyPI pins: AWS
HealthOmics MCP Server's workflow linters (CVE-2026-142134) and three for Langflow
(CVE-2026-128877, CVE-2026-127066, CVE-2026-120628). KiCad MCP Pro (CVE-2026-141546) is one row
for PyPI and its npm launcher. The eight Docker MCP Gateway records go to
AAK-MCP-GATEWAY-DEPLOY-001, a rule written beside this batch; here only their records and ledger
rows are checked. claw-code (CVE-2026-128115) is read again and still gets no row. Ranges were
read in the wheels, the npm tarballs, at the release tags and in the image tags; NVD's records
are saved unedited under tests/fixtures/nvd_cna as the API returned them, and
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07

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
    return _write(root, "compose.yaml", f"services:\n  s:\n    image: {image}\n")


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


JOINLY, GEMINI, HEALTHOMICS, CKAN = ("CVE-2026-142487", "CVE-2026-142216", "CVE-2026-142134",
                                     "CVE-2026-92146")
LF_HOST, LF_A2A, LF_PRIV = "CVE-2026-128877", "CVE-2026-127066", "CVE-2026-120628"
DBHUB, DOCS_CSRF, DOCS_XSS, KICAD, N8N = ("CVE-2026-142225", "CVE-2026-142221", "CVE-2026-142222",
                                          "CVE-2026-141546", "CVE-2026-142024")
CLAW = "CVE-2026-128115"

JOINLY_PIN = "AAK-MCP-JOINLY-CVE-2026-142487-001"
GEMINI_PIN = "AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001"
HEALTHOMICS_PIN = "AAK-MCP-HEALTHOMICS-CVE-2026-142134-001"
HEALTHOMICS_OLD = "AAK-MCP-HEALTHOMICS-CVE-2026-15415-001"
CKAN_PIN = "AAK-MCP-CKAN-CVE-2026-92146-001"
CKAN_OLD = "AAK-MCP-CKAN-CVE-2026-73846-001"
LF_HOST_PIN = "AAK-MCP-LANGFLOW-CVE-2026-128877-001"
LF_A2A_PIN = "AAK-LANGFLOW-CVE-2026-127066-001"
LF_PRIV_PIN = "AAK-MCP-LANGFLOW-CVE-2026-120628-001"
LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"
DBHUB_PIN = "AAK-MCP-DBHUB-CVE-2026-142225-001"
DBHUB_OLD = ("AAK-MCP-DBHUB-CVE-2026-134803-001", "AAK-MCP-DBHUB-CVE-2026-136441-001")
DOCS_CSRF_PIN = "AAK-MCP-DOCSERVER-CVE-2026-142221-001"
DOCS_XSS_PIN = "AAK-MCP-DOCSERVER-CVE-2026-142222-001"
KICAD_PIN = "AAK-MCP-KICAD-CVE-2026-141546-001"
N8N_PIN = "AAK-N8N-CVE-2026-142024-001"
LANGFLOW_PINS = (LF_HOST_PIN, LF_A2A_PIN, LF_PRIV_PIN)
DOCS_PINS = (DOCS_CSRF_PIN, DOCS_XSS_PIN)

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    JOINLY_PIN: (JOINLY, Severity.CRITICAL, "cve-2026-142487-joinly",
                 ["MCP05:2025", "MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04", "ASI05"]),
    GEMINI_PIN: (GEMINI, Severity.HIGH, "cve-2026-142216-gemini-mcp-tool",
                 ["MCP05:2025", "MCP04:2025"], ["ASI02", "ASI04", "ASI05"]),
    HEALTHOMICS_PIN: (HEALTHOMICS, Severity.HIGH, "cve-2026-142134-aws-healthomics-mcp-server",
                      ["MCP05:2025", "MCP04:2025"], ["ASI04", "ASI05"]),
    CKAN_PIN: (CKAN, Severity.MEDIUM, "cve-2026-92146-ckan-mcp-server", ["MCP05:2025", "MCP04:2025"],
               ["ASI02", "ASI04"]),
    LF_HOST_PIN: (LF_HOST, Severity.HIGH, "cve-2026-128877-langflow",
                  ["MCP05:2025", "MCP01:2025", "MCP04:2025"], ["ASI02", "ASI03", "ASI04"]),
    LF_A2A_PIN: (LF_A2A, Severity.MEDIUM, "cve-2026-127066-langflow", [], ["ASI03", "ASI04", "ASI07"]),
    LF_PRIV_PIN: (LF_PRIV, Severity.MEDIUM, "cve-2026-120628-langflow",
                  ["MCP02:2025", "MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"]),
    DBHUB_PIN: (DBHUB, Severity.MEDIUM, "cve-2026-142225-dbhub", ["MCP04:2025"], ["ASI02", "ASI04"]),
    DOCS_CSRF_PIN: (DOCS_CSRF, Severity.MEDIUM, "cve-2026-142221-mcp-documentation-server",
                    ["MCP07:2025", "MCP06:2025", "MCP04:2025"], ["ASI04", "ASI06"]),
    DOCS_XSS_PIN: (DOCS_XSS, Severity.MEDIUM, "cve-2026-142222-mcp-documentation-server", ["MCP04:2025"],
                   ["ASI04", "ASI06"]),
    KICAD_PIN: (KICAD, Severity.MEDIUM, "cve-2026-141546-kicad-mcp-pro", ["MCP05:2025", "MCP04:2025"],
                ["ASI02", "ASI04"]),
    N8N_PIN: (N8N, Severity.MEDIUM, "cve-2026-142024-n8n", [], ["ASI03", "ASI04"]),
}
PACKAGE_PINS = sorted(set(NEW) - {JOINLY_PIN})


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (JOINLY, "Joinly 0.3.2 before 0.5.4 contains an unsafe reflection vulnerability in the MCP server"),
    (GEMINI, "gemini-mcp-tool through 1.1.8 contains an argument injection vulnerability in executeGeminiCLI()"),
    (HEALTHOMICS, "Uncontrolled search path element in the workflow linting tools in AWS HealthOmics MCP Server"),
    (CKAN, "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.119"),
    (LF_HOST, "IBM Langflow OSS 1.0.0 through 1.13.0 agentic MCP endpoint uses an internal client"),
    (LF_A2A, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an unauthenticated attacker to trigger"),
    (LF_PRIV, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to obtain"),
    (DBHUB, "Bytebase DBHub through 2.1.0 contains a regular expression denial of service vulnerability"),
    (DOCS_CSRF, "mcp-documentation-server through 1.15.3 contains a cross-site request forgery vulnerability"),
    (DOCS_XSS, "mcp-documentation-server through 1.15.3 contains a stored cross-site scripting vulnerability"),
    (KICAD, "KiCad MCP Pro is an MCP server connecting AI agents to KiCad schematic and PCB workflows. "
            "Prior to 4.20.1"),
    (N8N, "A vulnerability was detected in n8n-io n8n up to 2.50.5."),
    (CLAW, "claw-code versions 0.1.11 through 0.1.16 load stdio MCP server definitions"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (JOINLY, "cvssMetricV31", 9.8, "CRITICAL"),
    (GEMINI, "cvssMetricV31", 7.5, "HIGH"),
    (HEALTHOMICS, "cvssMetricV31", 7.8, "HIGH"),
    (CKAN, "cvssMetricV31", 6.8, "MEDIUM"),
    (LF_HOST, "cvssMetricV31", 8.5, "HIGH"),
    (LF_A2A, "cvssMetricV31", 6.5, "MEDIUM"),
    (LF_PRIV, "cvssMetricV31", 5.4, "MEDIUM"),
    (DBHUB, "cvssMetricV31", 6.5, "MEDIUM"),       # 4.0 says 7.1 HIGH; 3.1 decides the band
    (DOCS_CSRF, "cvssMetricV31", 4.3, "MEDIUM"),
    (DOCS_XSS, "cvssMetricV31", 6.1, "MEDIUM"),
    (KICAD, "cvssMetricV31", 5.0, "MEDIUM"),
    (N8N, "cvssMetricV31", 6.3, "MEDIUM"),
])
def test_scores_decide_each_band(cve: str, metric: str, score: float, severity: str) -> None:
    data = _nvd(cve)["cve"]["metrics"][metric][0]["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (score, severity)
    rule_id = next(r for r, spec in NEW.items() if spec[0] == cve)
    assert RULES[rule_id].severity.name == severity


@pytest.mark.parametrize(("cve", "affected"), [
    (JOINLY, {"vendor": "joinly-ai", "product": "joinly", "packageURL": "pkg:github/joinly-ai/joinly",
              "versions": [{"version": "0.3.2", "lessThan": "0.5.4", "versionType": "semver", "status": "affected"}]}),
    (HEALTHOMICS, {"vendor": "AWS", "product": "aws-healthomics-mcp-server",
                   "versions": [{"version": "0.0.9", "lessThan": "0.1.10", "versionType": "custom",
                                 "status": "affected"}]}),
    (CKAN, {"vendor": "ondata", "product": "ckan-mcp-server", "versions": [{"version": "< 0.4.119", "status": "affected"}]}),
    (KICAD, {"vendor": "oaslananka", "product": "kicad-mcp-pro", "versions": [{"version": "< 4.20.1", "status": "affected"}]}),
])
def test_how_the_records_name_their_software(cve: str, affected: dict[str, Any]) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert {k: data[k] for k in affected} == affected


def test_n8n_record_lists_six_releases_by_cpe() -> None:
    (block,) = _nvd(N8N)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert data["cpes"] == ["cpe:2.3:a:n8n:n8n:*:*:*:*:*:*:*:*"] and "packageURL" not in data
    assert [v["version"] for v in data["versions"]] == [f"2.50.{n}" for n in range(6)]


@pytest.mark.parametrize("cve", [LF_HOST, LF_A2A, LF_PRIV])
def test_langflow_records_name_ibm_bulletin_7297616(cve: str) -> None:
    record = _nvd(cve)["cve"]
    assert [r["url"] for r in record["references"]] == ["https://www.ibm.com/support/pages/node/7297616"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": "1.13.0", "versionType": "semver",
                                 "status": "affected"}]


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert "STA-08" in rule.aicm_references
    assert "2026-12-03" in rule.limitations
    assert len(rule.adversa_references) == 1


@pytest.mark.parametrize("rule_id", PACKAGE_PINS)
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


def test_joinly_is_an_image_rule_that_names_the_code_shape_rule() -> None:
    limitations = RULES[JOINLY_PIN].limitations
    assert limitations.startswith("Reads image references only")
    assert "the code shape is AAK-MCP-HEADER-CLASS-001" in limitations
    assert limitations.endswith("commented-out lines are skipped.")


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
        GEMINI_PIN: [(("gemini-mcp-tool",), None, (1, 0, 3), (), False, "js", None)],
        HEALTHOMICS_PIN: [(("awslabs.aws-healthomics-mcp-server",), (0, 1, 10), (0, 0, 9), (), True, "py", None)],
        CKAN_PIN: [(("@aborruso/ckan-mcp-server",), (0, 4, 119), None, (), True, "js", None)],
        LF_HOST_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        LF_A2A_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        LF_PRIV_PIN: [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None)],
        DBHUB_PIN: [(("@bytebase/dbhub",), None, (0, 12, 0), (), False, "js", None)],
        DOCS_CSRF_PIN: [(("@andrea9293/mcp-documentation-server",), None, (1, 13, 0), (), False, "js", None)],
        DOCS_XSS_PIN: [(("@andrea9293/mcp-documentation-server",), None, (1, 13, 0), (), False, "js", None)],
        KICAD_PIN: [(("kicad-mcp-pro",), (4, 20, 1), None, (), True, None, None)],
        N8N_PIN: [(("n8n",), (2, 50, 6), (2, 50, 0), (), True, "js", None)],
    }


def test_image_rows() -> None:
    rows = {(p.image, p.rule_id): (p.introduced, p.floor, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id in NEW}
    assert rows == {
        ("ghcr.io/joinly-ai/joinly", JOINLY_PIN): ((0, 3, 2), (0, 5, 4), (JOINLY,), False, None),
        ("bytebase/dbhub", DBHUB_PIN): ((0, 12, 0), (2, 1, 1), (DBHUB,), True, None),
    }


def test_the_older_rows_stand() -> None:
    rows = {(p.rule_id, p.names): (p.floor, p.introduced, p.requires_version) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[(HEALTHOMICS_OLD, ("awslabs.aws-healthomics-mcp-server",))] == ((0, 0, 36), None, False)
    assert rows[(CKAN_OLD, ("@aborruso/ckan-mcp-server",))] == ((0, 4, 112), None, False)
    assert rows[(LF_OLD, ("langflow",))] == ((1, 13, 0), (1, 0, 0), False)
    assert rows[(DBHUB_OLD[0], ("@bytebase/dbhub",))] == ((1, 7, 0), (0, 18, 0), True)
    assert rows[(DBHUB_OLD[1], ("@bytebase/dbhub",))] == ((0, 22, 6), (0, 5, 0), True)
    n8n = {rule_id: floor for (rule_id, names), (floor, _i, _r) in rows.items() if names == ("n8n",)}
    assert n8n == {"AAK-MCP-N8N-CVE-2026-59207-001": (2, 41, 4), "AAK-MCP-N8N-CVE-2026-65594-001": (2, 29, 8),
                   "AAK-MCP-N8N-CVE-2026-72768-001": (2, 41, 4), "AAK-MCP-N8N-CVE-2026-126386-001": (1, 123, 89),
                   N8N_PIN: (2, 50, 6)}


# ---- joinly, CVE-2026-142487 ----------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("ghcr.io/joinly-ai/joinly:v0.1.0", False),       # GHCR's first tag
    ("ghcr.io/joinly-ai/joinly:v0.3.1", False),       # `_resolve` takes dotted paths, no header read
    ("ghcr.io/joinly-ai/joinly:v0.3.2", True),        # `_extract_settings()` arrives
    ("ghcr.io/joinly-ai/joinly:v0.3.3-lite", True),   # the -lite and -cuda builds read as their release
    ("ghcr.io/joinly-ai/joinly:v0.5.0", True),
    ("ghcr.io/joinly-ai/joinly:v0.5.3", True),        # the last affected tag
    ("ghcr.io/joinly-ai/joinly:v0.5.3-cuda", True),
    ("ghcr.io/joinly-ai/joinly:v0.5.4", False),       # dotted paths refused (0e420f5c)
    ("ghcr.io/joinly-ai/joinly:v0.5.4-cuda", False),
    ("ghcr.io/joinly-ai/joinly:latest", False),       # the v0.5.4 digest on 2026-12-03
    ("ghcr.io/joinly-ai/joinly:latest-cuda", False),
    ("ghcr.io/joinly-ai/joinly:main", False),         # a branch build states no version
    ("ghcr.io/joinly-ai/joinly", False),
    ("ghcr.io/joinly-ai/joinly-client:v0.5.0", False),
])
def test_joinly_images(tmp_path: Path, image: str, fires: bool) -> None:
    assert (JOINLY_PIN in _image_ids(_compose(tmp_path, image))) is fires


def test_joinly_docker_run_in_an_mcp_config(tmp_path: Path) -> None:
    root = _mcp(tmp_path, "docker", "run", "-i", "--rm", "-p", "8000:8000", "ghcr.io/joinly-ai/joinly:v0.5.0")
    assert JOINLY_PIN in _image_ids(root)


@pytest.mark.parametrize(("name", "line"), [
    ("requirements.txt", "joinly==0.5.0\n"),           # PyPI's `joinly` is another project's 0.1.1
    ("requirements.txt", "joinly-client==0.1.18\n"),   # joinly's client runs no server
])
def test_joinly_has_no_package_row(tmp_path: Path, name: str, line: str) -> None:
    root = _write(tmp_path, name, line)
    assert JOINLY_PIN not in _pin_ids(root) and JOINLY_PIN not in _image_ids(root)
    assert not [p for p in mcp_cve_pins_2026_07._PINS if "joinly" in " ".join(p.names)]


def test_joinly_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(JOINLY), nvd_feed.load_package_map()) == []
    assert _entries(JOINLY) == []


# ---- gemini-mcp-tool, CVE-2026-142216 -------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("1.0.0", False),      # `gemini -p` only, no model argument
    ("1.0.2", False),
    ("1.0.3", True),       # `model` and `-m` arrive
    ("1.1.0", True),
    ("1.1.8", True),       # the newest and `latest` on 2026-12-03, unchanged
    ("^1.1.0", True),
    ("<1.0.3", False),
    ("*", True),           # no fixed release: a reference that states no version is reported
])
def test_gemini_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (GEMINI_PIN in _pin_ids(_package_json(tmp_path, "gemini-mcp-tool", version))) is fires


@pytest.mark.parametrize(("package", "fires"), [
    ("gemini-mcp-tool", True), ("gemini-mcp-tool@latest", True), ("gemini-mcp-tool@1.1.8", True),
    ("gemini-mcp-tool@1.0.2", False),
])
def test_gemini_npx_launches(tmp_path: Path, package: str, fires: bool) -> None:
    assert (GEMINI_PIN in _pin_ids(_mcp(tmp_path, "npx", "-y", package))) is fires


def test_gemini_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert GEMINI_PIN in _pin_ids(_npm_lock(tmp_path / "a", "gemini-mcp-tool", "1.1.8"))
    assert GEMINI_PIN not in _pin_ids(_requirements(tmp_path / "b", "gemini-mcp-tool==1.1.8"))


# ---- AWS HealthOmics MCP Server, CVE-2026-142134 --------------------------------------------


@pytest.mark.parametrize(("line", "new", "old"), [
    ("awslabs.aws-healthomics-mcp-server==0.0.8", False, True),    # no linting tools
    ("awslabs.aws-healthomics-mcp-server==0.0.9", True, True),     # the linters arrive with the bundle as cwd
    ("awslabs.aws-healthomics-mcp-server==0.0.35", True, True),
    ("awslabs.aws-healthomics-mcp-server==0.0.36", True, False),   # the older row's fix
    ("awslabs.aws-healthomics-mcp-server==0.1.9", True, False),    # the last affected release
    ("awslabs.aws-healthomics-mcp-server==0.1.10", False, False),  # an empty cwd and -P; `latest`
    ("awslabs.aws-healthomics-mcp-server", False, True),           # the new row needs a version
    ("awslabs.aws-healthomics-mcp-server>=0.1,<0.2", True, False),
    ("awslabs.aws-healthomics-mcp-server>=0.1.10", False, False),
])
def test_healthomics_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (HEALTHOMICS_PIN in found, HEALTHOMICS_OLD in found) == (new, old)


def test_healthomics_uvx_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert HEALTHOMICS_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "awslabs.aws-healthomics-mcp-server@0.1.9"))
    assert HEALTHOMICS_PIN not in _pin_ids(_mcp(tmp_path / "b", "uvx", "awslabs.aws-healthomics-mcp-server@latest"))
    assert HEALTHOMICS_PIN in _pin_ids(_uv_lock(tmp_path / "c", "awslabs.aws-healthomics-mcp-server", "0.1.9"))
    assert HEALTHOMICS_PIN not in _pin_ids(_package_json(tmp_path / "d", "awslabs.aws-healthomics-mcp-server", "0.1.9"))


def test_healthomics_record_maps_to_no_package() -> None:
    assert _entries(HEALTHOMICS) == []


# ---- CKAN MCP Server, CVE-2026-92146 --------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "old"), [
    ("0.3.1", True, True),       # no address check at all; the record names no lower bound
    ("0.4.106", True, True),     # prefix test inside validateServerUrl
    ("0.4.108", True, True),     # isBlockedIp arrives
    ("0.4.111", True, True),
    ("0.4.112", True, False),    # the older row's floor
    ("0.4.118", True, False),    # the advisory's last affected release
    ("0.4.119", False, False),   # parses and classifies the address
    ("0.4.147", False, False),   # `latest` on 2026-12-03
    ("^0.4.112", True, False),
    ("*", False, True),          # the new row needs a version
])
def test_ckan_package_json(tmp_path: Path, version: str, new: bool, old: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@aborruso/ckan-mcp-server", version))
    assert (CKAN_PIN in found, CKAN_OLD in found) == (new, old)


def test_ckan_npx_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert CKAN_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@aborruso/ckan-mcp-server@0.4.118"))
    assert CKAN_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@aborruso/ckan-mcp-server"))
    assert CKAN_PIN in _pin_ids(_npm_lock(tmp_path / "c", "@aborruso/ckan-mcp-server", "0.4.118"))
    assert CKAN_PIN not in _pin_ids(_requirements(tmp_path / "d", "ckan-mcp-server==0.0.1"))


def test_ckan_record_maps_to_no_package() -> None:
    assert _entries(CKAN) == []


# ---- Langflow, CVE-2026-128877, CVE-2026-127066 and CVE-2026-120628 --------------------------


@pytest.mark.parametrize(("line", "new", "old"), [
    ("langflow==0.6.12", False, False),     # below IBM's range
    ("langflow==1.0.0", True, True),        # IBM's lower bound, though no endpoint yet
    ("langflow==1.11.0", True, True),       # the A2A routes arrive
    ("langflow==1.12.0", True, True),       # the agentic MCP endpoint arrives
    ("langflow==1.12.9", True, True),       # carries the backported fixes, inside IBM's range
    ("langflow==1.12.10", True, True),
    ("langflow==1.13.0.dev47", True, False),  # a pre-release reads as 1.13.0
    ("langflow==1.13.0", True, False),      # passed the older row, inside these records
    ("langflow==1.13.1rc0", False, False),  # reads as 1.13.1, uploaded before 86e36e80
    ("langflow==1.13.1", False, False),     # IBM's fix
    ("langflow==1.13.5", False, False),     # `latest` on 2026-12-03
    ("langflow", False, True),              # the new rows need a version
    ("langflow>=1.13,<1.14", True, False),
    ("langflow>=1.13.1", False, False),
])
def test_langflow_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert {rule_id: rule_id in found for rule_id in LANGFLOW_PINS} == dict.fromkeys(LANGFLOW_PINS, new)
    assert (LF_OLD in found) is old


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.0")))
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_uv_lock(tmp_path / "b", "langflow", "1.13.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_package_json(tmp_path / "c", "langflow", "1.5.1")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "d", "langflow-base==0.12.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "e", "lfx==1.12.0")))


@pytest.mark.parametrize("cve", [LF_HOST, LF_A2A, LF_PRIV])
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
    _cache(LF_HOST, LF_A2A, LF_PRIV)
    root = _uv_lock(tmp_path, "langflow", version)
    found = _rule_ids(root)
    for cve, rule_id in ((LF_HOST, LF_HOST_PIN), (LF_A2A, LF_A2A_PIN), (LF_PRIV, LF_PRIV_PIN)):
        assert (rule_id in found) is pinned
        assert bool(_known(root, cve)) is fed


# ---- DBHub, CVE-2026-142225 -----------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.11.10", False),    # no likePatternToRegex
    ("0.12.0", True),      # search_objects arrives
    ("1.7.0", True),
    ("2.1.0", True),       # the newest and `latest` on 2026-12-03
    ("^2.0.0", True),
    ("<0.12.0", False),
    ("*", True),           # no fixed release
])
def test_dbhub_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (DBHUB_PIN in _pin_ids(_package_json(tmp_path, "@bytebase/dbhub", version))) is fires


def test_dbhub_npx_lockfile_and_twins(tmp_path: Path) -> None:
    assert DBHUB_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@bytebase/dbhub", "--transport", "http"))
    assert DBHUB_PIN in _pin_ids(_npm_lock(tmp_path / "b", "@bytebase/dbhub", "2.1.0"))
    assert DBHUB_PIN not in _pin_ids(_package_json(tmp_path / "c", "dbhub", "2.1.0"))
    assert DBHUB_PIN not in _pin_ids(_requirements(tmp_path / "d", "dbhub==2.1.0"))


@pytest.mark.parametrize(("image", "fires"), [
    ("bytebase/dbhub:0.11.6", False),   # the image before 0.12.0
    ("bytebase/dbhub:0.13.0", True),    # Docker Hub has no 0.12.0 image
    ("bytebase/dbhub:1.7.1", True),
    ("bytebase/dbhub:2.1.0", True),
    ("bytebase/dbhub:2.1.1", False),    # the floor is the next patch, not a fix
    ("bytebase/dbhub:latest", True),    # pushed on 2026-12-02 from main
    ("bytebase/dbhub", True),
    ("docker.io/bytebase/dbhub:2.1.0", False),
])
def test_dbhub_images(tmp_path: Path, image: str, fires: bool) -> None:
    assert (DBHUB_PIN in _image_ids(_compose(tmp_path, image))) is fires


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("0.11.10", False, True),    # below the pin's start, the record's range reaches it
    ("2.1.0", True, False),      # the pin reports the record's CVE on the line
])
def test_dbhub_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    assert nvd_feed.record_packages(_nvd(DBHUB), nvd_feed.load_package_map()) == [
        ("npm", "@bytebase/dbhub", "packageURL")]
    _cache(DBHUB)
    root = _npm_lock(tmp_path, "@bytebase/dbhub", version)
    assert (DBHUB_PIN in _rule_ids(root)) is pinned
    assert bool(_known(root, DBHUB)) is fed


# ---- MCP Documentation Server, CVE-2026-142221 and CVE-2026-142222 --------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("1.1.0", False),      # npm's first
    ("1.12.0", False),     # no web server
    ("1.13.0", True),      # the Web UI arrives
    ("1.15.3", True),      # the newest and `latest` on 2026-12-03
    ("^1.13.0", True),
    ("<1.13.0", False),
    ("*", True),           # no fixed release
])
def test_docs_server_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@andrea9293/mcp-documentation-server", version))
    assert {rule_id: rule_id in found for rule_id in DOCS_PINS} == dict.fromkeys(DOCS_PINS, fires)


def test_docs_server_npx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(DOCS_PINS) <= set(_pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@andrea9293/mcp-documentation-server")))
    assert set(DOCS_PINS) <= set(_pin_ids(_npm_lock(tmp_path / "b", "@andrea9293/mcp-documentation-server", "1.15.3")))
    assert not set(DOCS_PINS) & set(_pin_ids(_requirements(tmp_path / "c", "mcp-documentation-server==0.1.0")))
    assert not set(DOCS_PINS) & set(_pin_ids(_package_json(tmp_path / "d", "mcp-documentation-server", "1.15.3")))


@pytest.mark.parametrize(("cve", "rule_id"), [(DOCS_CSRF, DOCS_CSRF_PIN), (DOCS_XSS, DOCS_XSS_PIN)])
@pytest.mark.parametrize(("version", "pinned", "fed"), [("1.12.0", False, True), ("1.15.3", True, False)])
def test_docs_server_beside_the_advisory_feed(tmp_path: Path, cve: str, rule_id: str, version: str,
                                              pinned: bool, fed: bool) -> None:
    _cache(cve)
    root = _npm_lock(tmp_path, "@andrea9293/mcp-documentation-server", version)
    assert (rule_id in _rule_ids(root)) is pinned
    assert bool(_known(root, cve)) is fed


# ---- KiCad MCP Pro, CVE-2026-141546 ---------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("kicad-mcp-pro==3.13.0", True),    # PyPI's first wheel already joins the names
    ("kicad-mcp-pro==4.19.0", True),
    ("kicad-mcp-pro==4.20.0", True),    # the advisory's last affected release
    ("kicad-mcp-pro==4.20.1", False),   # one file name under the output directory
    ("kicad-mcp-pro==4.26.1", False),   # `latest` on 2026-12-03
    ("kicad-mcp-pro", False),           # a stated version is required
    ("kicad-mcp-pro>=4.20,<4.21", True),
    ("kicad-mcp-pro>=4.20.1", False),
])
def test_kicad_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (KICAD_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


@pytest.mark.parametrize(("command", "package", "fires"), [
    ("uvx", "kicad-mcp-pro@4.20.0", True),
    ("uvx", "kicad-mcp-pro", False),
    ("npx", "kicad-mcp-pro@4.20.0", True),     # the npm launcher runs uvx kicad-mcp-pro@4.20.0
    ("npx", "kicad-mcp-pro@4.20.1", False),
    ("npx", "kicad-mcp-pro", False),
])
def test_kicad_launches_on_both_registries(tmp_path: Path, command: str, package: str, fires: bool) -> None:
    assert (KICAD_PIN in _pin_ids(_mcp(tmp_path, command, "-y", package) if command == "npx"
                                  else _mcp(tmp_path, command, package))) is fires


def test_kicad_npm_launcher_and_lockfiles(tmp_path: Path) -> None:
    assert KICAD_PIN in _pin_ids(_package_json(tmp_path / "a", "kicad-mcp-pro", "4.20.0"))
    assert KICAD_PIN in _pin_ids(_npm_lock(tmp_path / "b", "kicad-mcp-pro", "4.20.0"))
    assert KICAD_PIN in _pin_ids(_uv_lock(tmp_path / "c", "kicad-mcp-pro", "4.20.0"))
    assert KICAD_PIN not in _pin_ids(_package_json(tmp_path / "d", "kicad-mcp-pro", "4.20.1"))


def test_kicad_record_maps_to_no_package() -> None:
    assert _entries(KICAD) == []


# ---- n8n Agents, CVE-2026-142024 ------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("2.47.0", False),     # the same handler file, outside the record's list
    ("2.49.9", False),     # `stable` on 2026-12-03, the same handler, outside the list
    ("2.50.0", True),      # the record's first release
    ("2.50.3", True),
    ("2.50.5", True),      # the record's last release
    ("2.50.6", False),     # `latest`, the same handler, no fix named: not reported
    ("~2.50.0", True),
    ("*", False),          # a stated version is required
])
def test_n8n_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (N8N_PIN in _pin_ids(_package_json(tmp_path, "n8n", version))) is fires


def test_n8n_npx_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert N8N_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "n8n@2.50.5"))
    assert N8N_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "n8n"))
    assert N8N_PIN in _pin_ids(_npm_lock(tmp_path / "c", "n8n", "2.50.5"))
    assert N8N_PIN not in _pin_ids(_requirements(tmp_path / "d", "n8n==2.50.1"))   # PyPI's n8n is 0.11.0
    assert N8N_PIN not in _pin_ids(_package_json(tmp_path / "e", "n8n-mcp", "2.50.1"))


def test_n8n_fix_label_names_no_fix() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == N8N_PIN]
    assert row.fix_label.startswith("no release the record names")


def test_n8n_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(N8N), nvd_feed.load_package_map()) == []
    assert _entries(N8N) == []


# ---- gemini-mcp-tool beside the advisory feed -----------------------------------------------


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("1.0.2", False, True),      # no model argument, but inside the record's range
    ("1.1.8", True, False),      # the pin reports the record's CVE on the line
])
def test_gemini_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    assert nvd_feed.record_packages(_nvd(GEMINI), nvd_feed.load_package_map()) == [
        ("npm", "gemini-mcp-tool", "packageURL")]
    _cache(GEMINI)
    root = _npm_lock(tmp_path, "gemini-mcp-tool", version)
    assert (GEMINI_PIN in _rule_ids(root)) is pinned
    assert bool(_known(root, GEMINI)) is fed


# ---- claw-code, CVE-2026-128115: still no row -----------------------------------------------


def test_claw_code_record_names_the_product_alone() -> None:
    (block,) = _nvd(CLAW)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("ultraworkers", "claw-code")
    assert not {"packageURL", "collectionURL", "cpes", "repo"} & set(data)
    assert _entries(CLAW) == []


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "claw-code==0.1.14\n"),   # PyPI's claw-code is a 0.2.x Ollama REPL
    ("requirements.txt", "claw-code==0.2.3\n"),
    ("package.json", json.dumps({"dependencies": {"claw-code": "0.1.14"}})),
])
def test_claw_code_has_no_row(tmp_path: Path, name: str, text: str) -> None:
    root = _write(tmp_path, name, text)
    assert not [f for f in run_scan(root).findings if CLAW in (f.evidence + " ".join(f.cve_references))]
    assert not [p for p in mcp_cve_pins_2026_07._PINS if "claw-code" in p.names]


# ---- Docker MCP Gateway: the records and their ledger rows ---------------------------------

GATEWAY_RULE = "AAK-MCP-GATEWAY-DEPLOY-001"
# CVE -> (introduced, fixed, CVSS 4.0 score, CWE), as the GitHub CNA records give them
GATEWAY: dict[str, tuple[str | None, str, float, str]] = {
    "CVE-2026-76092": ("0.25.0", "0.43.1", 9.2, "CWE-306"),
    "CVE-2026-76093": ("0.13.0", "0.43.1", 2.3, "CWE-918"),
    "CVE-2026-76094": ("0.4.1", "0.43.1", 7.7, "CWE-347"),
    "CVE-2026-76095": ("0.35.0", "0.43.1", 6.8, "CWE-22"),
    "CVE-2026-76097": ("0.25.0", "0.43.1", 5.7, "CWE-862"),
    "CVE-2026-76099": ("0.9.3", "0.43.1", 9.0, "CWE-862"),
    "CVE-2026-55887": ("0.21.0", "0.42.2", 8.7, "CWE-88"),
    "CVE-2025-64443": (None, "0.28.0", 7.3, "CWE-749"),
}


@pytest.mark.parametrize("cve", sorted(GATEWAY))
def test_gateway_records(cve: str) -> None:
    introduced, fixed, score, cwe = GATEWAY[cve]
    record = _nvd(cve)["cve"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("docker", "mcp-gateway")
    (version,) = data["versions"]
    expected = f">= {introduced}, < {fixed}" if introduced else f"< {fixed}"
    assert version["version"] == expected
    (v40,) = [m for m in record["metrics"]["cvssMetricV40"] if m["source"] == "security-advisories@github.com"]
    assert v40["cvssData"]["baseScore"] == score
    assert [w["description"][0]["value"] for w in record["weaknesses"]
            if w["source"] == "security-advisories@github.com"] == [cwe]
    assert _entries(cve) == []    # no package coordinate: `aak update` adds nothing


def test_gateway_records_fixed_in_0_43_1_and_earlier() -> None:
    fixed = {cve: spec[1] for cve, spec in GATEWAY.items()}
    assert sorted(c for c, f in fixed.items() if f == "0.43.1") == [
        "CVE-2026-76092", "CVE-2026-76093", "CVE-2026-76094", "CVE-2026-76095", "CVE-2026-76097", "CVE-2026-76099"]
    assert (fixed["CVE-2026-55887"], fixed["CVE-2025-64443"]) == ("0.42.2", "0.28.0")
    nvd31 = _nvd("CVE-2025-64443")["cve"]["metrics"]["cvssMetricV31"][0]
    assert (nvd31["source"], nvd31["cvssData"]["baseScore"]) == ("nvd@nist.gov", 9.6)


@pytest.mark.parametrize("cve", sorted(GATEWAY))
def test_the_gateway_rule_names_each_record_once_it_is_merged(cve: str) -> None:
    if GATEWAY_RULE not in RULES:
        pytest.skip("the gateway lane writes AAK-MCP-GATEWAY-DEPLOY-001; it merges beside this batch")
    assert cve in RULES[GATEWAY_RULE].cve_references


# ---- the ledger -----------------------------------------------------------------------------

LEDGER_ROWS: dict[str, str] = {
    JOINLY: JOINLY_PIN, GEMINI: GEMINI_PIN, HEALTHOMICS: HEALTHOMICS_PIN, CKAN: CKAN_PIN,
    LF_HOST: LF_HOST_PIN, LF_A2A: LF_A2A_PIN, LF_PRIV: LF_PRIV_PIN, DBHUB: DBHUB_PIN,
    DOCS_CSRF: DOCS_CSRF_PIN, DOCS_XSS: DOCS_XSS_PIN, KICAD: KICAD_PIN, N8N: N8N_PIN,
    **dict.fromkeys(GATEWAY, GATEWAY_RULE),
}
READ_AGAIN = (CLAW,)


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    start = text.index("\n## 2026-12-03 ")
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "says"), sorted(LEDGER_ROWS.items()))
def test_every_record_has_one_ledger_row(cve: str, says: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("| not filed |") and f"`{says}`" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(LEDGER_ROWS)


def test_no_row_says_out_of_scope() -> None:
    assert not [row for row in _ledger_section_rows() if "out of scope" in row.lower()]


def test_claw_code_is_answered_in_prose_with_no_second_row() -> None:
    """Its row is in the 2026-12-02 section; a row here would re-date it on the latency page."""
    assert not [line for line in _ledger_section_rows() if line.startswith(f"| {CLAW} ")]
    rows = [line for line in LEDGER.read_text(encoding="utf-8").splitlines() if line.startswith(f"| {CLAW} ")]
    assert len(rows) == 1 and "**Out of scope**" in rows[0]


@pytest.mark.parametrize("cve", sorted(LEDGER_ROWS) + list(READ_AGAIN))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h]


@pytest.mark.parametrize(("cve", "rule_id"), sorted((c, r) for c, r in LEDGER_ROWS.items() if r in NEW))
def test_each_new_rule_names_its_record(cve: str, rule_id: str) -> None:
    assert cve in RULES[rule_id].cve_references


def test_the_title_counts_the_new_rules() -> None:
    """Twelve rules here and the gateway lane's AAK-MCP-GATEWAY-DEPLOY-001."""
    assert len(NEW) == 12 and all(rule_id in RULES for rule_id in NEW)
    assert _ledger_section().splitlines()[1].endswith(", 13 new rules")
    named = {rule_id for line in _ledger_section_rows() if "**New " in line
             for rule_id in [*NEW, GATEWAY_RULE] if f"`{rule_id}`" in line}
    assert named == set(NEW) | {GATEWAY_RULE}


def test_the_section_sits_above_the_2026_12_02_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    assert text.index("\n## 2026-12-03 ") < text.index("\n## 2026-12-02 ")
