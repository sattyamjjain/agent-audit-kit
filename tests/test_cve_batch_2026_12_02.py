"""2026-12-02 intake: agent and MCP records published from 30 Nov to 2 Dec 2026, and LiteLLM's KEV record.

Sixteen new rules. PyPI pins: Jupyter MCP Server (CVE-2026-137189, with an image row), LiteLLM's
custom-code guardrail (CVE-2026-40217, on CISA's KEV list), PraisonAIUI's `aiui`
(CVE-2026-140348), mcp-use's code mode (CVE-2026-140133, no fix), Hermes Agent's dashboard
(CVE-2026-140425 and CVE-2026-53869), IBM ContextForge's LLM Chat (CVE-2026-136657, with an image
row) and Strands Agents Tools' `http_request` (CVE-2026-137930). npm pins: mcp-fetch-server
(CVE-2026-141591 and CVE-2025-65513), two for zereight's GitLab server (CVE-2026-140426,
CVE-2026-137187), Language Servers for AWS (CVE-2026-137931 and CVE-2026-137932), PinePaper
(CVE-2026-137188), PowerShell MCP (CVE-2026-137184) and Kimi Code (CVE-2026-139889, no fix).
Image pins: Plugged.in (CVE-2026-137186) and Agent Zero (CVE-2026-138389, no fix).
CVE-2026-102735 joins the mcp-server-kubernetes rule of 2026-11-26 with no bound moved;
claw-code (CVE-2026-128115) publishes nothing a project can declare or launch; the three
codebase-memory-mcp records keep their rows. Ranges were read in the wheels, the npm tarballs,
at the release tags and in the image tags; NVD's records are saved unedited under
tests/fixtures/nvd_cna as the API returned them, and `CHANGELOG.cves.md` holds the reasoning.
Nothing here touches the network.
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
KNOWN, KNOWN_LAUNCH = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002"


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


# ---- Jupyter MCP Server, LiteLLM and PraisonAIUI: CVE-2026-137189, CVE-2026-40217, CVE-2026-140348 ----

JUPYTER_HOST, LITELLM_KEV, AIUI_AUTH = "CVE-2026-137189", "CVE-2026-40217", "CVE-2026-140348"
JUPYTER_HOST_PIN = "AAK-MCP-JUPYTER-CVE-2026-137189-001"
JUPYTER_ROUTES_PIN = "AAK-MCP-JUPYTER-CVE-2026-77318-001"
LITELLM_KEV_PIN = "AAK-MCP-LITELLM-CVE-2026-40217-001"
LITELLM_MCP_PIN = "AAK-MCP-LITELLM-CVE-2026-59822-001"
AIUI_AUTH_PIN = "AAK-MCP-AIUI-CVE-2026-140348-001"
JUPYTER_LITELLM_OSV = HERE / "fixtures" / "osv"

JUPYTER_LITELLM_AIUI_RULES: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    JUPYTER_HOST_PIN: (JUPYTER_HOST, Severity.CRITICAL, "cve-2026-137189-jupyter-mcp-server",
                       ["MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"]),
    LITELLM_KEV_PIN: (LITELLM_KEV, Severity.HIGH, "cve-2026-40217-litellm", ["MCP04:2025"], ["ASI04", "ASI05"]),
    AIUI_AUTH_PIN: (AIUI_AUTH, Severity.CRITICAL, "cve-2026-140348-aiui", [], ["ASI03", "ASI04"]),
}


def _jupyter_litellm_cache_osv(*idents: str) -> None:
    """The cached feed `aak update` writes, holding these OSV records (HOME is per test)."""
    from datetime import datetime, timezone

    collector = advisory_feed.Collector()
    for ident in idents:
        record = json.loads((JUPYTER_LITELLM_OSV / f"{ident}.json").read_text(encoding="utf-8"))
        for ecosystem in sorted({a["package"]["ecosystem"] for a in record["affected"]}):
            collector.add(ecosystem, record)
    collector.write(now=datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc))


@pytest.mark.parametrize(("cve", "opening"), [
    (JUPYTER_HOST, "Jupyter MCP Server is a Model Context Protocol server for Jupyter. Prior to 2.1.3, "
                   "ManagementRouteSecurityMiddleware"),
    (LITELLM_KEV, "LiteLLM through 2026-04-08 allows remote attackers to execute arbitrary code via bytecode "
                  "rewriting at the /guardrails/test_custom_code URI."),
    (AIUI_AUTH, "PraisonAI before 0.3.155 contains an authentication bypass vulnerability"),
])
def test_jupyter_litellm_aiui_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


def test_jupyter_litellm_aiui_how_the_records_name_their_software() -> None:
    (jupyter,) = _nvd(JUPYTER_HOST)["cve"]["affected"]
    assert jupyter["affectedData"] == [{"vendor": "datalayer", "product": "jupyter-mcp-server",
                                        "versions": [{"version": "< 2.1.3", "status": "affected"}]}]
    litellm = {block["source"]: block for block in _nvd(LITELLM_KEV)["cve"]["affected"]}
    (mitre,) = litellm["cve@mitre.org"]["affectedData"]
    assert (mitre["vendor"], mitre["product"], mitre["versions"][0]["versionType"]) == ("BerriAI", "LiteLLM", "custom")
    (aiui,) = _nvd(AIUI_AUTH)["cve"]["affected"]
    (data,) = aiui["affectedData"]
    assert (data["product"], data["packageURL"]) == ("PraisonAI", "pkg:pypi/aiui")
    assert data["versions"][0] == {"version": "0", "lessThan": "0.3.155", "versionType": "semver", "status": "affected"}


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (JUPYTER_HOST, "cvssMetricV40", 9.3, "CRITICAL"),     # no CVSS 3.1 score: 4.0 decides
    (LITELLM_KEV, "cvssMetricV31", 8.8, "HIGH"),
    (AIUI_AUTH, "cvssMetricV31", 9.1, "CRITICAL"),
])
def test_jupyter_litellm_aiui_scores(cve: str, metric: str, score: float, severity: str) -> None:
    metrics = _nvd(cve)["cve"]["metrics"]
    assert (JUPYTER_HOST == cve) is ("cvssMetricV31" not in metrics)
    data = metrics[metric][0]["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (score, severity)


def test_litellm_record_is_on_the_kev_list() -> None:
    record = json.loads((NVD_CNA / f"{LITELLM_KEV}.json").read_text(encoding="utf-8"))
    refs = [r["url"] for r in record["vulnerabilities"][0]["cve"]["references"]]
    assert "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-40217" in refs


@pytest.mark.parametrize("rule_id", sorted(JUPYTER_LITELLM_AIUI_RULES))
def test_jupyter_litellm_aiui_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic = JUPYTER_LITELLM_AIUI_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert "STA-08" in rule.aicm_references
    assert rule.limitations.endswith("a lockfile entry keeps its line at any depth.")
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations
    assert "2026-12-02" in rule.limitations


def test_litellm_kev_is_an_incident_reference_not_a_cve() -> None:
    """A KEV date in cve_references would reach OpenVEX, the advisory body's NVD links and
    the coverage map's CVE count as if it were a CVE id."""
    assert RULES[LITELLM_KEV_PIN].incident_references == ["CISA-KEV-2026-11-18-LITELLM"]


@pytest.mark.parametrize("rule_id", sorted(JUPYTER_LITELLM_AIUI_RULES))
def test_jupyter_litellm_aiui_fixture_pairs(rule_id: str) -> None:
    _cve, _severity, fixture, _mcp, _agentic = JUPYTER_LITELLM_AIUI_RULES[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number == 1
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_jupyter_litellm_aiui_pin_rows() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in JUPYTER_LITELLM_AIUI_RULES}
    assert {rid: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for rid, p in rows.items()} == {
        JUPYTER_HOST_PIN: (("jupyter-mcp-server",), (2, 1, 3), None, (), True, "py"),
        LITELLM_KEV_PIN: (("litellm",), (1, 83, 10), (1, 81, 8), (), True, "py"),
        AIUI_AUTH_PIN: (("aiui",), (0, 3, 155), (0, 3, 56), (), True, "py"),
    }


def test_the_older_jupyter_and_litellm_rows_stand() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS}
    assert (rows[JUPYTER_ROUTES_PIN].floor, rows[JUPYTER_ROUTES_PIN].introduced) == ((1, 0, 3), (0, 5, 0))
    assert (rows[LITELLM_MCP_PIN].floor, rows[LITELLM_MCP_PIN].introduced) == ((1, 84, 0), None)
    litellm = rows["AAK-MCP-LITELLM-CVE-2026-114612-001"]
    assert (litellm.floor, litellm.introduced) == ((1, 100, 4), (1, 87, 0))


# ---- Jupyter MCP Server, CVE-2026-137189 ----------------------------------------------------


@pytest.mark.parametrize(("line", "host", "routes"), [
    ("jupyter-mcp-server==0.1.0", True, False),   # no management route; the record names no lower bound
    ("jupyter-mcp-server==0.4.0", True, False),
    ("jupyter-mcp-server==0.5.0", True, True),    # /api/connect arrives, unchecked
    ("jupyter-mcp-server==1.0.2", True, True),    # both rows
    ("jupyter-mcp-server==1.0.3", True, False),   # the Host-header check arrives
    ("jupyter-mcp-server==2.1.2", True, False),   # the last release with it alone
    ("jupyter-mcp-server==2.1.3", False, False),  # adds the loopback-peer check (5db55d55)
    ("jupyter-mcp-server==2.2.6", False, False),  # `latest` on 2026-12-02
    ("jupyter-mcp-server", False, False),         # a stated version is required
    ("jupyter-mcp-server>=2.0,<2.1.3", True, False),
    ("jupyter-mcp-server>=2.1.3", False, False),
    ("jupyter_mcp_server[all]==2.1.0", True, False),
])
def test_jupyter_host_header_requirements(tmp_path: Path, line: str, host: bool, routes: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (JUPYTER_HOST_PIN in found, JUPYTER_ROUTES_PIN in found) == (host, routes)


@pytest.mark.parametrize(("package", "fires"), [
    ("jupyter-mcp-server@2.1.2", True), ("jupyter-mcp-server==2.1.2", True),
    ("jupyter-mcp-server@2.1.3", False), ("jupyter-mcp-server@latest", False), ("jupyter-mcp-server", False),
])
def test_jupyter_host_header_uvx_launches(tmp_path: Path, package: str, fires: bool) -> None:
    assert (JUPYTER_HOST_PIN in _pin_ids(_mcp(tmp_path, "uvx", package))) is fires


def test_jupyter_host_header_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert JUPYTER_HOST_PIN in _pin_ids(_uv_lock(tmp_path / "a", "jupyter-mcp-server", "2.1.2"))
    assert JUPYTER_HOST_PIN not in _pin_ids(_package_json(tmp_path / "b", "jupyter-mcp-server", "2.1.2"))


def test_jupyter_host_header_image_row() -> None:
    rows = {(p.image, p.rule_id): (p.introduced, p.floor, p.cves, p.floating_affected)
            for p in container_image_pins._PINS if p.image == "datalayer/jupyter-mcp-server"
            and p.rule_id in (JUPYTER_ROUTES_PIN, JUPYTER_HOST_PIN)}
    assert rows == {
        ("datalayer/jupyter-mcp-server", JUPYTER_ROUTES_PIN): ((0, 5, 0), (1, 0, 3), ("CVE-2026-77318",), False),
        ("datalayer/jupyter-mcp-server", JUPYTER_HOST_PIN): (None, (2, 1, 3), (JUPYTER_HOST,), False),
    }


@pytest.mark.parametrize(("image", "host", "routes"), [
    ("datalayer/jupyter-mcp-server:0.0.1", True, False),    # Docker Hub's oldest tag (2025-03)
    ("datalayer/jupyter-mcp-server:0.4.0", True, False),
    ("datalayer/jupyter-mcp-server:1.0.1", True, True),     # an image PyPI has no release for
    ("datalayer/jupyter-mcp-server:1.0.2", True, True),
    ("datalayer/jupyter-mcp-server:1.0.3", True, False),
    ("datalayer/jupyter-mcp-server:2.1.2", True, False),
    ("datalayer/jupyter-mcp-server:2.1.3", False, False),
    ("datalayer/jupyter-mcp-server:2.2.6", False, False),
    ("datalayer/jupyter-mcp-server:latest", False, False),  # the 2.2.6 digest
    ("datalayer/jupyter-mcp-server", False, False),
    ("docker.io/datalayer/jupyter-mcp-server:2.1.2", False, False),
])
def test_jupyter_host_header_images(tmp_path: Path, image: str, host: bool, routes: bool) -> None:
    found = _image_ids(_compose(tmp_path, image))
    assert (JUPYTER_HOST_PIN in found, JUPYTER_ROUTES_PIN in found) == (host, routes)


def test_jupyter_host_header_docker_run_in_an_mcp_config(tmp_path: Path) -> None:
    root = _mcp(tmp_path, "docker", "run", "-i", "--rm", "datalayer/jupyter-mcp-server:2.1.2")
    assert JUPYTER_HOST_PIN in _image_ids(root)


@pytest.mark.parametrize(("version", "pinned", "fed"), [("2.1.2", True, False), ("2.1.3", False, False)])
def test_jupyter_host_header_feed_stands_down_for_the_pin(tmp_path: Path, version: str, pinned: bool,
                                                          fed: bool) -> None:
    _jupyter_litellm_cache_osv("GHSA-f8rf-rcrx-h6r9")
    root = _uv_lock(tmp_path, "jupyter-mcp-server", version)
    assert (JUPYTER_HOST_PIN in {f.rule_id for f in run_scan(root).findings}) is pinned
    assert bool(_known(root, JUPYTER_HOST)) is fed


# ---- LiteLLM, CVE-2026-40217 ----------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("litellm==1.81.7", False),          # no custom-code guardrail
    ("litellm==1.81.8", True),           # the endpoint arrives, any key may call it
    ("litellm==1.81.9.dev1", True),      # a pre-release reads as 1.81.9
    ("litellm==1.82.6", True),           # proxy admin only, the same sandbox
    ("litellm==1.83.8", True),           # the last release with the hand-rolled sandbox
    ("litellm[proxy]==1.83.8", True),
    ("litellm==1.83.9", True),           # inside the GHSA and PYSEC range, though it ships RestrictedPython
    ("litellm==1.83.10", False),         # the GHSA and PYSEC fix, the same guardrail code as 1.83.9
    ("litellm==1.83.11", False),
    ("litellm==1.84.0", False),
    ("litellm==1.112.0", False),         # `latest` on 2026-12-02
    ("litellm", False),                  # a stated version is required here
    ("litellm>=1.83,<1.84", True),
    ("litellm>=1.83.9", True),           # admits 1.83.9
    ("litellm>=1.83.10", False),
])
def test_litellm_kev_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (LITELLM_KEV_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


@pytest.mark.parametrize("line", ["litellm", "litellm==1.83.8", "litellm==1.83.9"])
def test_litellm_older_row_still_reports_below_1_84_0(tmp_path: Path, line: str) -> None:
    assert LITELLM_MCP_PIN in _pin_ids(_requirements(tmp_path, line))


def test_litellm_kev_uvx_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert LITELLM_KEV_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "litellm[proxy]@1.83.8"))
    assert LITELLM_KEV_PIN in _pin_ids(_uv_lock(tmp_path / "b", "litellm", "1.82.6"))
    assert LITELLM_KEV_PIN not in _pin_ids(_package_json(tmp_path / "c", "litellm", "1.83.8"))


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("1.83.8", True, False),     # the pin reports the record's CVE on the line, so the feed stands down
    ("1.83.9", True, False),     # inside both ranges: the pin reports it, and the feed stands down
    ("1.83.10", False, False),
])
def test_litellm_kev_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    _jupyter_litellm_cache_osv("GHSA-wxxx-gvqv-xp7p")
    root = _uv_lock(tmp_path, "litellm", version)
    assert (LITELLM_KEV_PIN in {f.rule_id for f in run_scan(root).findings}) is pinned
    assert bool(_known(root, LITELLM_KEV)) is fed


def test_litellm_kev_record_maps_to_no_package() -> None:
    """MITRE's record names a hash and Red Hat's ADP names containers; `aak update` takes the
    range from OSV (GHSA-wxxx-gvqv-xp7p, PYSEC-2026-2601), not from NVD."""
    assert nvd_feed.record_packages(_nvd(LITELLM_KEV), nvd_feed.load_package_map()) == []
    assert _entries(LITELLM_KEV) == []


# ---- PraisonAIUI (aiui), CVE-2026-140348 ----------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("aiui==0.3.1", False),        # no server
    ("aiui==0.3.2", False),        # the server and its unprefixed routes, before AUTH_ENFORCE
    ("aiui==0.3.55", False),
    ("aiui==0.3.56", True),        # AUTH_ENFORCE and the /api/-only middleware arrive
    ("aiui==0.3.100", True),
    ("aiui==0.3.154", True),       # the advisory's last affected release
    ("aiui==0.3.155", False),      # deny by default
    ("aiui==0.3.199", False),      # `latest` on 2026-12-02
    ("aiui", False),               # a stated version is required
    ("aiui[all]>=0.3.150", True),
    ("aiui>=0.3.155,<0.4", False),
])
def test_aiui_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (AIUI_AUTH_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_aiui_uvx_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert AIUI_AUTH_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "aiui@0.3.154"))
    assert AIUI_AUTH_PIN in _pin_ids(_uv_lock(tmp_path / "b", "aiui", "0.3.154"))
    assert AIUI_AUTH_PIN not in _pin_ids(_package_json(tmp_path / "c", "aiui", "1.0.1"))   # a 2017 npm package


def test_aiui_record_maps_to_pypi_by_package_url() -> None:
    assert nvd_feed.record_packages(_nvd(AIUI_AUTH), nvd_feed.load_package_map()) == [("PyPI", "aiui", "packageURL")]
    (entry,) = _entries(AIUI_AUTH)
    assert (entry["ranges"], entry["fixed"], entry["severity"]) == (
        [{"introduced": "0", "fixed": "0.3.155"}], ["0.3.155"], "CRITICAL")


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("0.3.55", False, True),       # below the pin's start, the record's range reaches it
    ("0.3.154", True, False),      # the pin reports the record's CVE on the line
    ("0.3.155", False, False),
])
def test_aiui_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    _cache(AIUI_AUTH)
    root = _uv_lock(tmp_path, "aiui", version)
    assert (AIUI_AUTH_PIN in {f.rule_id for f in run_scan(root).findings}) is pinned
    assert bool(_known(root, AIUI_AUTH)) is fed


# ---- mcp-fetch-server (CVE-2026-141591, CVE-2025-65513), mcp-use (CVE-2026-140133) and ------
# ---- Hermes Agent (CVE-2026-140425, CVE-2026-53869) -------------------------------------------

FETCH_PIN = "AAK-MCP-FETCHSERVER-CVE-2026-141591-001"
MCPUSE_PIN = "AAK-MCP-MCPUSE-CVE-2026-140133-001"
HERMES_PIN = "AAK-HERMES-CVE-2026-140425-001"
FETCH_CVE, FETCH_OLD_CVE, MCPUSE_CVE, HERMES_CVE, HERMES_REBIND_CVE = (
    "CVE-2026-141591", "CVE-2025-65513", "CVE-2026-140133", "CVE-2026-140425", "CVE-2026-53869")

G2_PIN_RULES: dict[str, tuple[list[str], Severity, str, list[str], list[str], list[str]]] = {
    FETCH_PIN: ([FETCH_CVE, FETCH_OLD_CVE], Severity.HIGH, "cve-2026-141591-mcp-fetch-server",
                ["MCP05:2025", "MCP04:2025"], ["ASI02", "ASI04"], ["ADV-SSRF-02"]),
    MCPUSE_PIN: ([MCPUSE_CVE], Severity.HIGH, "cve-2026-140133-mcp-use",
                 ["MCP05:2025", "MCP04:2025"], ["ASI04", "ASI05"], ["ADV-INJECT-05"]),
    HERMES_PIN: ([HERMES_CVE, HERMES_REBIND_CVE], Severity.HIGH, "cve-2026-140425-hermes-agent",
                 [], ["ASI03", "ASI04", "ASI05"], ["ADV-SUPPLY-04"]),
}


def _g2_affected(cve: str) -> dict[str, Any]:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    return data


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (FETCH_CVE, "mcp-fetch-server 1.1.0 before 1.2.0 contains a server-side request forgery vulnerability"),
    (FETCH_OLD_CVE, "fetch-mcp v1.0.2 and before is vulnerable to Server-Side Request Forgery (SSRF)"),
    (MCPUSE_CVE, "A vulnerability was determined in mcp-use up to 1.7.1."),
    (HERMES_CVE, "Hermes Agent 0.16.0 before 0.22.7 contains a permissive CORS and WebSocket origin check"),
    (HERMES_REBIND_CVE, "Hermes Agent before 0.16.0 contains a DNS rebinding vulnerability in WebSocket endpoints"),
])
def test_g2_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "names", "versions"), [
    (FETCH_CVE, {"vendor": "zcaceres", "product": "mcp-fetch-server", "packageURL": "pkg:npm/mcp-fetch-server",
                 "repo": "https://github.com/zcaceres/fetch-mcp"},
     [{"version": "1.1.0", "lessThan": "1.2.0", "versionType": "semver", "status": "affected"}]),
    (MCPUSE_CVE, {"product": "mcp-use", "cpes": ["cpe:2.3:a:mcp-use:mcp-use:*:*:*:*:*:*:*:*"],
                  "modules": ["CodeExecutor"]},
     [{"version": "1.7.0", "status": "affected"}, {"version": "1.7.1", "status": "affected"}]),
    (HERMES_CVE, {"vendor": "NousResearch", "product": "hermes-agent", "packageURL": "pkg:pypi/hermes-agent"},
     [{"version": "0.16.0", "lessThan": "0.22.7", "versionType": "semver", "status": "affected"}]),
    (HERMES_REBIND_CVE, {"vendor": "NousResearch", "product": "hermes-agent", "packageURL": "pkg:pypi/hermes-agent"},
     [{"version": "0", "lessThan": "0.16.0", "versionType": "semver", "status": "affected"},
      {"version": "0.16.0", "versionType": "semver", "status": "unaffected"}]),
])
def test_g2_how_each_record_names_its_software(cve: str, names: dict[str, Any], versions: list[Any]) -> None:
    data = _g2_affected(cve)
    assert {key: data[key] for key in names} == names
    assert data["versions"] == versions


def test_g2_the_2025_fetch_mcp_record_names_only_a_cpe_range() -> None:
    """MITRE's record has no CNA product data; NVD's own CPE range ends at 1.0.2."""
    record = _nvd(FETCH_OLD_CVE)["cve"]
    assert _g2_affected(FETCH_OLD_CVE)["product"] == "n/a"
    ((match,),) = [node["cpeMatch"] for cfg in record["configurations"] for node in cfg["nodes"]]
    assert (match["criteria"], match["versionEndIncluding"]) == (
        "cpe:2.3:a:zcaceres:fetch_mcp_server:*:*:*:*:*:*:*:*", "1.0.2")


@pytest.mark.parametrize(("cve", "score", "severity"), [
    (FETCH_CVE, 8.6, "HIGH"), (FETCH_OLD_CVE, 7.5, "HIGH"), (MCPUSE_CVE, 7.3, "HIGH"),
    (HERMES_CVE, 7.0, "HIGH"), (HERMES_REBIND_CVE, 7.5, "HIGH"),
])
def test_g2_each_records_cvss_3_1_score(cve: str, score: float, severity: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, severity)


def test_g2_the_fetch_server_record_is_critical_only_under_cvss_4() -> None:
    """The order called it CRITICAL 9.2: that is the CVSS 4.0 score; the 3.1 band, HIGH, decides."""
    (metric,) = _nvd(FETCH_CVE)["cve"]["metrics"]["cvssMetricV40"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (9.2, "CRITICAL")
    assert RULES[FETCH_PIN].severity is Severity.HIGH


@pytest.mark.parametrize(("cve", "entry"), [
    (FETCH_CVE, ("npm", "mcp-fetch-server", [{"introduced": "1.1.0", "fixed": "1.2.0"}], ["1.2.0"], "HIGH")),
    (HERMES_CVE, ("PyPI", "hermes-agent", [{"introduced": "0.16.0", "fixed": "0.22.7"}], ["0.22.7"], "HIGH")),
    (HERMES_REBIND_CVE, ("PyPI", "hermes-agent", [{"introduced": "0", "fixed": "0.16.0"}], ["0.16.0"], "HIGH")),
])
def test_g2_the_packageurl_records_reach_the_advisory_feed(cve: str, entry: tuple[Any, ...]) -> None:
    (only,) = _entries(cve)
    assert (only["ecosystem"], only["name"], only["ranges"], only["fixed"], only["severity"]) == entry


@pytest.mark.parametrize("cve", [MCPUSE_CVE, FETCH_OLD_CVE])
def test_g2_the_cpe_only_records_map_to_nothing(cve: str) -> None:
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(G2_PIN_RULES))
def test_g2_rule_metadata(rule_id: str) -> None:
    cves, severity, _fixture, mcp, agentic, adversa = G2_PIN_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == cves
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == adversa
    assert "STA-08" in rule.aicm_references
    assert rule.limitations.endswith("a lockfile entry keeps its line at any depth.")
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations
    for cve in cves:
        assert cve in rule.description


@pytest.mark.parametrize("rule_id", sorted(G2_PIN_RULES))
def test_g2_fixture_pair(rule_id: str) -> None:
    fixture = G2_PIN_RULES[rule_id][2]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_g2_the_pin_rows() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in G2_PIN_RULES}
    assert {rid: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for rid, p in rows.items()} == {
        FETCH_PIN: (("mcp-fetch-server",), (1, 2, 0), None, (), True, "js"),
        MCPUSE_PIN: (("mcp-use",), None, (1, 4, 1), (), False, "py"),
        HERMES_PIN: (("hermes-agent",), (0, 22, 7), None, (), False, "py"),
    }


# ---- mcp-fetch-server -----------------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("1.0.0", True),            # the first release: the whole URL went to private-ip (CVE-2025-65513)
    ("1.0.2", True),            # the last of that line
    ("1.1.0", True),            # validateUrl on the bare hostname: CVE-2026-141591 begins
    ("1.1.2", True),            # the last affected release
    ("1.2.0", False),           # normalizeHostname, isLocalHostname, isReservedIP
    ("2.0.1", False),           # `latest` on 2026-12-02
    ("latest", False),          # a dist-tag states no version, and one is required
    ("^1.1.0", True),
    ("~1.0.2", True),
    ("^1.2.0", False),
])
def test_g2_fetch_server_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (FETCH_PIN in _pin_ids(_package_json(tmp_path, "mcp-fetch-server", version))) is fires


@pytest.mark.parametrize(("args", "fires"), [
    (["-y", "mcp-fetch-server@1.1.2"], True),
    (["-y", "mcp-fetch-server@1.2.0"], False),
    (["mcp-fetch-server"], False),            # the README's form: no version, `latest` is fixed
])
def test_g2_fetch_server_npx_launch(tmp_path: Path, args: list[str], fires: bool) -> None:
    assert (FETCH_PIN in _pin_ids(_mcp(tmp_path, "npx", *args))) is fires


def test_g2_fetch_server_lockfile_entry_is_judged(tmp_path: Path) -> None:
    assert FETCH_PIN in _pin_ids(_npm_lock(tmp_path, "mcp-fetch-server", "1.1.1"))


def test_g2_fetch_server_pypi_namesake_is_not_judged(tmp_path: Path) -> None:
    """PyPI's `mcp-fetch-server` (0.1.5 to 0.1.9, a placeholder author) is another project."""
    assert FETCH_PIN not in _pin_ids(_requirements(tmp_path, "mcp-fetch-server==0.1.9"))


@pytest.mark.parametrize(("version", "pinned"), [("1.1.2", True), ("1.2.0", False)])
def test_g2_fetch_server_feed_finding_stands_down_for_the_pin(tmp_path: Path, version: str, pinned: bool) -> None:
    """After `aak update` the packageURL record gives AAK-KNOWN-VULN-001 an npm entry for
    1.1.0 below 1.2.0; where the pin reports the same line, the feed finding stands down."""
    _cache(FETCH_CVE)
    root = _package_json(tmp_path, "mcp-fetch-server", version)
    found = {f.rule_id for f in run_scan(root).findings}
    assert (FETCH_PIN in found) is pinned
    assert KNOWN not in found
    assert not _known(root, FETCH_CVE)


# ---- mcp-use --------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("mcp-use==1.3.13", False),     # no code mode
    ("mcp-use==1.4.0", False),      # still none
    ("mcp-use==1.4.1", True),       # code_executor.py and the execute_code tool arrive
    ("mcp-use==1.6.0", True),
    ("mcp-use==1.7.0", True),       # the CNA's two releases
    ("mcp-use==1.7.1", True),       # `latest` on 2026-12-02, unfixed
    ("mcp-use", True),              # resolves to an affected release
    ("mcp_use>=1.3", True),         # PEP 503 name, a range that admits 1.4.1
    ("mcp-use<1.4.1", False),       # admits nothing from 1.4.1
    ("mcp-use[search]==1.7.1", True),
])
def test_g2_mcp_use_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (MCPUSE_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_g2_mcp_use_lockfile_and_uvx_are_judged(tmp_path: Path) -> None:
    assert MCPUSE_PIN in _pin_ids(_uv_lock(tmp_path / "a", "mcp-use", "1.7.1"))
    assert MCPUSE_PIN in _pin_ids(_mcp(tmp_path / "b", "uvx", "mcp-use==1.5.0"))
    assert MCPUSE_PIN not in _pin_ids(_uv_lock(tmp_path / "c", "mcp-use", "1.4.0"))


@pytest.mark.parametrize("version", ["1.7.1", "2.12.10"])
def test_g2_mcp_use_npm_typescript_line_is_not_judged(tmp_path: Path, version: str) -> None:
    """npm's `mcp-use` is the TypeScript line, on its own numbers; the record names the Python file."""
    assert MCPUSE_PIN not in _pin_ids(_package_json(tmp_path, "mcp-use", version))


def test_g2_mcp_use_unversioned_evidence_says_no_release_is_fixed(tmp_path: Path) -> None:
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(_requirements(tmp_path, "mcp-use"))[0]
                  if f.rule_id == MCPUSE_PIN]
    assert "states no version AAK can read" in finding.evidence and "mcp-use issue 2816" in finding.evidence


# ---- Hermes Agent ---------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("hermes-agent==0.13.0", True),     # PyPI's first: any-port CORS and the token in index.html
    ("hermes-agent==0.14.0", True),     # no WebSocket Host or Origin check (CVE-2026-53869)
    ("hermes-agent==0.15.0", True),     # that check arrives (PR 31685); the CORS rule stays
    ("hermes-agent==0.15.2", True),
    ("hermes-agent==0.16.0", True),     # the record's start: chat WebSockets on by default
    ("hermes-agent==0.19.0", True),     # PyPI's newest on 2026-12-02
    ("hermes-agent==0.22.6", True),     # the last affected release, on GitHub only
    ("hermes-agent==0.22.7", False),    # PR 146636 trusts the bound origin only
    ("hermes-agent==0.23.5", False),
    ("hermes-agent", True),             # PyPI resolves to 0.19.0, affected
    ("hermes_agent>=0.19", True),
    ("hermes-agent>=0.22.7", False),
])
def test_g2_hermes_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (HERMES_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_g2_hermes_lockfile_and_uvx_are_judged(tmp_path: Path) -> None:
    assert HERMES_PIN in _pin_ids(_uv_lock(tmp_path / "a", "hermes-agent", "0.18.2"))
    assert HERMES_PIN in _pin_ids(_mcp(tmp_path / "b", "uvx", "hermes-agent==0.19.0"))


@pytest.mark.parametrize("version", ["0.16.0", "0.22.6"])
def test_g2_hermes_unofficial_npm_bridge_is_not_judged(tmp_path: Path, version: str) -> None:
    """npm's `hermes-agent` is wyrtensi's unofficial bridge; the record names PyPI's package."""
    assert HERMES_PIN not in _pin_ids(_package_json(tmp_path, "hermes-agent", version))


def test_g2_hermes_image_is_not_read(tmp_path: Path) -> None:
    """The image runs the dashboard behind an auth gate (its docker guide), so no row reads it."""
    root = _compose(tmp_path, "nousresearch/hermes-agent:v0.22.6")
    assert not [f for f in run_scan(root).findings if HERMES_CVE in f.evidence or f.rule_id == HERMES_PIN]


@pytest.mark.parametrize(("version", "pinned"), [("0.15.0", True), ("0.19.0", True), ("0.22.7", False)])
def test_g2_hermes_feed_findings_stand_down_for_the_pin(tmp_path: Path, version: str, pinned: bool) -> None:
    """After `aak update` both packageURL records give AAK-KNOWN-VULN-001 a PyPI entry. The
    pin carries both CVE ids, so the feed's 0.15.0 finding for CVE-2026-53869 (the record's
    range, below 0.16.0) and its 0.19.0 finding for CVE-2026-140425 stand down on its line."""
    _cache(HERMES_CVE, HERMES_REBIND_CVE)
    root = _requirements(tmp_path, f"hermes-agent=={version}")
    found = {f.rule_id for f in run_scan(root).findings}
    assert (HERMES_PIN in found) is pinned
    assert KNOWN not in found


# ---- @zereight/mcp-gitlab, Language Servers for AWS, PinePaper, mcp-server-kubernetes ---------

GITLAB_CATALOG_PIN = "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001"
GITLAB_APIREQ_PIN = "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001"
GITLAB_CRITICAL_PIN = "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-61560-001"
AWSLSP_PIN = "AAK-MCP-AWSLSP-CVE-2026-137931-001"
PINEPAPER_PIN = "AAK-MCP-PINEPAPER-CVE-2026-137188-001"
K8S_ROW_PIN = "AAK-MCP-K8S-CVE-2026-134817-001"
GITLAB_CATALOG, GITLAB_APIREQ = "CVE-2026-140426", "CVE-2026-137187"
AWSLSP_CONSENT, AWSLSP_OPERATOR, AWSLSP_ORIGINAL = "CVE-2026-137931", "CVE-2026-137932", "CVE-2026-12957"
PINEPAPER, K8S_SSE, K8S_FLAGS = "CVE-2026-137188", "CVE-2026-102735", "CVE-2026-134817"
G3_GITLAB = "@zereight/mcp-gitlab"
G3_AWSLSP = "@aws/lsp-codewhisperer"
G3_PINEPAPER = "@pinepaper.studio/mcp-server"

G3_PIN_RULES: dict[str, tuple[list[str], Severity, str, list[str], list[str]]] = {
    GITLAB_CATALOG_PIN: ([GITLAB_CATALOG], Severity.MEDIUM, "cve-2026-140426-zereight-mcp-gitlab",
                         ["MCP02:2025", "MCP04:2025"], ["ASI03", "ASI04"]),
    GITLAB_APIREQ_PIN: ([GITLAB_APIREQ], Severity.MEDIUM, "cve-2026-137187-zereight-mcp-gitlab",
                        ["MCP02:2025", "MCP04:2025"], ["ASI03", "ASI04"]),
    AWSLSP_PIN: ([AWSLSP_CONSENT, AWSLSP_OPERATOR], Severity.HIGH, "cve-2026-137931-aws-lsp-codewhisperer",
                 ["MCP04:2025", "MCP09:2025"], ["ASI04", "ASI09"]),
    PINEPAPER_PIN: ([PINEPAPER], Severity.MEDIUM, "cve-2026-137188-pinepaper-mcp-server",
                    ["MCP05:2025", "MCP04:2025"], ["ASI02", "ASI04"]),
}


def _g3_affected(cve: str) -> list[dict[str, Any]]:
    return [data for block in _nvd(cve)["cve"]["affected"] for data in block["affectedData"]]


def _g3_ids(root: Path, name: str, version: str) -> set[str]:
    return set(_pin_ids(_package_json(root, name, version)))


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (GITLAB_CATALOG, "Zereight gitlab-mcp 2.1.26 before 3.0.0 contains an authorization bypass vulnerability"),
    (GITLAB_APIREQ, "@zereight/mcp-gitlab is a Model Context Protocol server for GitLab. From 2.2.5 until 2.3.7,"),
    (AWSLSP_CONSENT, "Incomplete comparison in the MCP server consent check in Language Servers for AWS 1.65.0"),
    (AWSLSP_OPERATOR, "Use of an incorrect operator in the MCP server consent check in Language Servers for AWS"),
    (PINEPAPER, "PinePaper MCP server enables AI tools to create animated graphics with PinePaper Studio."),
    (K8S_SSE, "mcp-server-kubernetes is a Model Context Protocol server for Kubernetes cluster management. "
              "Prior to version 4.0.8, the SSE transport"),
])
def test_g3_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "ranges"), [
    (GITLAB_CATALOG, [("gitlab-mcp", [{"version": "2.1.26", "lessThan": "3.0.0", "versionType": "semver",
                                       "status": "affected"}])]),
    (GITLAB_APIREQ, [("gitlab-mcp", [{"version": ">= 2.2.5, < 2.3.7", "status": "affected"}])]),
    (AWSLSP_CONSENT, [
        ("language-servers", [{"version": "1.65.0", "lessThan": "1.78.0", "versionType": "custom", "status": "affected"}]),
        ("aws/lsp-codewhisperer", [{"version": "0.0.113", "lessThan": "0.0.127", "versionType": "custom",
                                    "status": "affected"}])]),
    (AWSLSP_OPERATOR, [
        ("language-servers", [{"version": "1.65.0", "lessThan": "1.71.0", "versionType": "custom", "status": "affected"}]),
        ("aws/lsp-codewhisperer", [{"version": "0.0.113", "lessThan": "0.0.120", "versionType": "custom",
                                    "status": "affected"}])]),
    (PINEPAPER, [("mcp-server", [{"version": ">= 1.6.13, < 1.6.22", "status": "affected"}])]),
    (K8S_SSE, [("mcp-server-kubernetes", [{"version": "< 4.0.8", "status": "affected"}])]),
])
def test_g3_the_ranges_each_record_states(cve: str, ranges: list[tuple[str, list[dict[str, str]]]]) -> None:
    assert [(data["product"], data["versions"]) for data in _g3_affected(cve)] == ranges


@pytest.mark.parametrize(("cve", "score"), [
    (GITLAB_CATALOG, 4.3), (GITLAB_APIREQ, 5.4), (AWSLSP_CONSENT, 7.8), (AWSLSP_OPERATOR, 7.8),
    (PINEPAPER, 6.1), (K8S_SSE, 7.5),
])
def test_g3_each_records_cvss_3_1_score(cve: str, score: float) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert metric["cvssData"]["baseScore"] == score


def test_g3_only_the_catalog_record_maps_to_a_package() -> None:
    """VulnCheck's record names `pkg:npm/%40zereight/mcp-gitlab`; the other five name a vendor
    and product alone, which no package row maps, so `aak update` carries only the first."""
    assert nvd_feed.record_packages(_nvd(GITLAB_CATALOG), nvd_feed.load_package_map()) == [
        ("npm", G3_GITLAB, "packageURL")]
    (entry,) = _entries(GITLAB_CATALOG)
    assert (entry["name"], entry["ranges"], entry["fixed"], entry["severity"]) == (
        G3_GITLAB, [{"introduced": "2.1.26", "fixed": "3.0.0"}], ["3.0.0"], "MEDIUM")
    for cve in (GITLAB_APIREQ, AWSLSP_CONSENT, AWSLSP_OPERATOR, PINEPAPER, K8S_SSE):
        assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
        assert _entries(cve) == []


# ---- the rules and their fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(G3_PIN_RULES))
def test_g3_rule_metadata(rule_id: str) -> None:
    cves, severity, _fixture, mcp, agentic = G3_PIN_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == cves and rule.severity is severity
    assert rule.category.value == "supply-chain"
    assert rule.owasp_mcp_references == mcp and rule.owasp_agentic_references == agentic
    assert len(rule.adversa_references) == 1 and "STA-08" in rule.aicm_references
    assert all(cve in rule.description for cve in cves)
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations
    assert "2026-12-02" in rule.limitations
    assert rule.limitations.endswith("a lockfile entry keeps its line at any depth.")


@pytest.mark.parametrize("rule_id", sorted(G3_PIN_RULES))
def test_g3_fixture_pair(rule_id: str) -> None:
    cves, severity, fixture, _mcp, _agentic = G3_PIN_RULES[rule_id]
    found = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(found) == 1 and found[0].line_number is not None
    assert found[0].severity is severity and found[0].cve_references == cves
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_g3_the_pin_rows() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in G3_PIN_RULES}
    assert {rid: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for rid, p in rows.items()} == {
        GITLAB_CATALOG_PIN: ((G3_GITLAB,), (3, 0, 0), (2, 1, 26), (), True, "js"),
        GITLAB_APIREQ_PIN: ((G3_GITLAB,), (2, 3, 7), (2, 2, 5), (), True, "js"),
        AWSLSP_PIN: ((G3_AWSLSP,), (0, 0, 127), (0, 0, 113), (), True, "js"),
        PINEPAPER_PIN: ((G3_PINEPAPER,), (1, 6, 22), (1, 6, 13), (), True, "js"),
    }


# ---- @zereight/mcp-gitlab, CVE-2026-140426 and CVE-2026-137187 ------------------------------


@pytest.mark.parametrize(("version", "catalog", "apireq"), [
    ("2.1.25", False, False),           # the allowlist, no catalog tools
    ("2.1.26", True, False),            # the catalog tools arrive unchecked
    ("2.2.4", True, False),             # no gitlab_api_request yet
    ("2.2.5", True, True),              # gitlab_api_request arrives with the early return
    ("2.3.6", True, True),
    ("2.3.7-next.135", True, False),    # no fix yet, but reads as 2.3.7: the lower fold
    ("2.3.7-next.139", True, False),    # carries 9faa3bea
    ("2.3.7", True, False),             # 9faa3bea
    ("2.3.31", True, False),            # the last 2.x release
    ("2.3.32-next.263", True, False),   # no fix yet
    ("2.3.32-next.271", True, False),   # carries 1165ed71 but reads as 2.3.32: the upper fold
    ("3.0.0", False, False),            # 1165ed71
    ("3.0.1-next.274", False, False),
    ("3.1.1", False, False),            # `latest` on 2026-12-02
    ("latest", False, False),           # a dist-tag states no version, and one is required
    ("next", False, False),
    ("^2.3.0", True, True),             # admits 2.3.0
    ("^2.3.7", True, False),
    ("^3.0.0", False, False),
])
def test_g3_gitlab_package_json(tmp_path: Path, version: str, catalog: bool, apireq: bool) -> None:
    ids = _g3_ids(tmp_path, G3_GITLAB, version)
    assert (GITLAB_CATALOG_PIN in ids, GITLAB_APIREQ_PIN in ids) == (catalog, apireq)


@pytest.mark.parametrize(("version", "critical"), [("2.1.29", True), ("2.1.30", False)])
def test_g3_gitlab_below_2_1_30_also_reports_the_critical_row(tmp_path: Path, version: str, critical: bool) -> None:
    ids = _g3_ids(tmp_path, G3_GITLAB, version)
    assert GITLAB_CATALOG_PIN in ids and GITLAB_APIREQ_PIN not in ids
    assert (GITLAB_CRITICAL_PIN in ids) is critical


def test_g3_gitlab_npx_launch_lockfile_and_unversioned(tmp_path: Path) -> None:
    assert {GITLAB_CATALOG_PIN, GITLAB_APIREQ_PIN} <= set(
        _pin_ids(_mcp(tmp_path / "a", "npx", "-y", f"{G3_GITLAB}@2.3.6")))
    assert {GITLAB_CATALOG_PIN, GITLAB_APIREQ_PIN} <= set(_pin_ids(_npm_lock(tmp_path / "b", G3_GITLAB, "2.3.6")))
    assert not {GITLAB_CATALOG_PIN, GITLAB_APIREQ_PIN} & set(_pin_ids(_mcp(tmp_path / "c", "npx", "-y", G3_GITLAB)))


def test_g3_gitlab_a_uvx_launch_is_not_judged(tmp_path: Path) -> None:
    """uvx reads PyPI, which has no such name; the rows are npm's."""
    root = _mcp(tmp_path, "uvx", f"{G3_GITLAB}@2.3.6")
    assert not {GITLAB_CATALOG_PIN, GITLAB_APIREQ_PIN} & set(_pin_ids(root))


@pytest.mark.parametrize(("version", "pinned"), [("2.3.31", True), ("3.0.0", False)])
def test_g3_the_catalog_feed_entry_stands_down_for_the_pin(tmp_path: Path, version: str, pinned: bool) -> None:
    """After `aak update` the packageURL makes an AAK-KNOWN-VULN-001 entry for the same CVE;
    it stands down where the pin reports the same line, and 3.0.0 is outside both."""
    _cache(GITLAB_CATALOG)
    root = _package_json(tmp_path, G3_GITLAB, version)
    assert (GITLAB_CATALOG_PIN in {f.rule_id for f in run_scan(root).findings}) is pinned
    assert _known(root, GITLAB_CATALOG) == []


def test_g3_the_critical_gitlab_row_is_unchanged() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == GITLAB_CRITICAL_PIN]
    assert (row.floor, row.introduced, row.ecosystem) == ((2, 1, 30), None, "js")
    assert RULES[GITLAB_CRITICAL_PIN].cve_references == ["CVE-2026-61560", "CVE-2026-61559", "CVE-2026-61568"]


# ---- Language Servers for AWS, CVE-2026-137931 and CVE-2026-137932 -------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.0.112", False),     # no consent store: CVE-2026-12957, not this rule
    ("0.0.113", True),      # the store arrives matching with `||`
    ("0.0.119", True),      # both records
    ("0.0.120", True),      # `&&`, the narrow fingerprint: CVE-2026-137931 alone
    ("0.0.126", True),
    ("0.0.127", False),     # the merged env and headers are hashed
    ("0.0.135", False),     # `latest` on 2026-12-02
    ("latest", False),
    ("^0.0.120", True),     # a caret on 0.0.x admits that patch alone
    ("^0.0.127", False),
    ("~0.0.126", True),
])
def test_g3_aws_language_server_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (AWSLSP_PIN in _g3_ids(tmp_path, G3_AWSLSP, version)) is fires


def test_g3_aws_language_server_lockfile_and_unversioned(tmp_path: Path) -> None:
    assert AWSLSP_PIN in _pin_ids(_npm_lock(tmp_path / "a", G3_AWSLSP, "0.0.119"))
    assert AWSLSP_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", G3_AWSLSP))


def test_g3_the_original_consent_record_is_not_this_rule() -> None:
    """CVE-2026-12957 (below 0.0.113, no consent store) is not ledgered and not claimed."""
    assert AWSLSP_ORIGINAL not in RULES[AWSLSP_PIN].cve_references
    assert AWSLSP_ORIGINAL in RULES[AWSLSP_PIN].limitations


# ---- PinePaper MCP server, CVE-2026-137188 ---------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("1.6.12", False),      # no server-side fetch of a tool's URL
    ("1.6.13", True),       # the import tools fetch it as given
    ("1.6.18", True),       # brand kit from_url too
    ("1.6.21", True),
    ("1.6.22", False),      # safeFetch
    ("1.7.1", False),       # `latest` on 2026-12-02
    ("latest", False),
    ("^1.6.0", True),
    ("^1.6.22", False),
])
def test_g3_pinepaper_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (PINEPAPER_PIN in _g3_ids(tmp_path, G3_PINEPAPER, version)) is fires


def test_g3_pinepaper_npx_launch_lockfile_and_unversioned(tmp_path: Path) -> None:
    assert PINEPAPER_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", f"{G3_PINEPAPER}@1.6.21"))
    assert PINEPAPER_PIN in _pin_ids(_npm_lock(tmp_path / "b", G3_PINEPAPER, "1.6.13"))
    assert PINEPAPER_PIN not in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", G3_PINEPAPER))


# ---- mcp-server-kubernetes, CVE-2026-102735 joins the CVE-2026-134817 row -------------------


def test_g3_the_kubernetes_rule_carries_the_sse_record() -> None:
    rule = RULES[K8S_ROW_PIN]
    assert rule.cve_references == [K8S_FLAGS, K8S_SSE] and rule.severity is Severity.HIGH
    assert K8S_SSE in rule.description and "GHSA-9j3p-gvw3-h8r8" in rule.description
    assert "below 4.0.8" in rule.title and K8S_SSE in rule.limitations


def test_g3_the_kubernetes_rows_keep_their_bounds() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == K8S_ROW_PIN]
    assert (row.floor, row.introduced, row.requires_version, row.ecosystem) == ((4, 1, 10), (0, 3, 0), True, "js")
    (image,) = [p for p in container_image_pins._PINS if p.rule_id == K8S_ROW_PIN]
    assert (image.floor, image.introduced, image.cves) == ((4, 1, 10), (0, 3, 0), (K8S_FLAGS, K8S_SSE))


@pytest.mark.parametrize(("version", "fires"), [
    ("0.3.0", True),        # no SSE transport yet: CVE-2026-134817 alone
    ("0.4.0", True),        # the SSE transport arrives (GHSA-9j3p-gvw3-h8r8: from 0.4.0)
    ("4.0.7", True),        # no Host check on SSE
    ("4.0.8", True),        # the Host check; CVE-2026-134817 alone
    ("4.1.9", True),
    ("4.1.10", False),
])
def test_g3_kubernetes_versions_on_the_joined_row(tmp_path: Path, version: str, fires: bool) -> None:
    assert (K8S_ROW_PIN in _g3_ids(tmp_path, "mcp-server-kubernetes", version)) is fires


def test_g3_the_sse_record_names_no_lower_bound_and_the_row_starts_below_the_transport() -> None:
    """NVD says only "below 4.0.8"; the GHSA and the tarballs put SSE at 0.4.0, inside the row."""
    (data,) = _g3_affected(K8S_SSE)
    assert data["versions"] == [{"version": "< 4.0.8", "status": "affected"}]
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == K8S_ROW_PIN]
    assert row.introduced is not None and row.introduced <= (0, 4, 0) and (4, 0, 8) <= row.floor


def test_g3_the_kubernetes_image_row_reports_the_sse_record(tmp_path: Path) -> None:
    root = _compose(tmp_path, "flux159/mcp-server-kubernetes:v4.0.7")
    (finding,) = [f for f in container_image_pins.scan(root)[0] if f.rule_id == K8S_ROW_PIN]
    assert finding.cve_references == [K8S_FLAGS, K8S_SSE]
    assert K8S_ROW_PIN not in _image_ids(_compose(tmp_path / "b", "flux159/mcp-server-kubernetes:v4.2.0"))


# ---- claw-code, IBM ContextForge LLM Chat, Strands Agents Tools, PowerShell MCP -------------

CONTEXTFORGE_LLMCHAT_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001"
STRANDSTOOLS_PIN = "AAK-STRANDSTOOLS-CVE-2026-137930-001"
POWERSHELL_PIN = "AAK-MCP-POWERSHELL-CVE-2026-137184-001"
CONTEXTFORGE_CRITICAL_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001"
CLAWCODE, CONTEXTFORGE_LLMCHAT, STRANDSTOOLS, POWERSHELL = (
    "CVE-2026-128115", "CVE-2026-136657", "CVE-2026-137930", "CVE-2026-137184")

G4_PIN_RULES: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    CONTEXTFORGE_LLMCHAT_PIN: (CONTEXTFORGE_LLMCHAT, Severity.MEDIUM, "cve-2026-136657-contextforge",
                               ["MCP05:2025", "MCP04:2025"], ["ASI02", "ASI04"]),
    STRANDSTOOLS_PIN: (STRANDSTOOLS, Severity.MEDIUM, "cve-2026-137930-strands-agents-tools", [], ["ASI03", "ASI04"]),
    POWERSHELL_PIN: (POWERSHELL, Severity.HIGH, "cve-2026-137184-powershell-mcp",
                     ["MCP01:2025", "MCP04:2025"], ["ASI03", "ASI04"]),
}


def _g4_affected(cve: str) -> dict[str, Any]:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    return data


@pytest.mark.parametrize(("cve", "opening"), [
    (CLAWCODE, "claw-code versions 0.1.11 through 0.1.16 load stdio MCP server definitions"),
    (CONTEXTFORGE_LLMCHAT, "IBM ContextForge MCP Gateway could allow an authenticated user to conduct server-side"),
    (STRANDSTOOLS, "Improper removal of sensitive information before transfer in the redirect handling"),
    (POWERSHELL, "PowerShell MCP is a Model Context Protocol server for headless Windows operations. Prior to 0.5.3"),
])
def test_g4_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "names", "versions"), [
    (CLAWCODE, {"vendor": "ultraworkers", "product": "claw-code"},
     [{"version": "0.1.11", "lessThanOrEqual": "0.1.16", "versionType": "semver", "status": "affected"}]),
    (CONTEXTFORGE_LLMCHAT, {"vendor": "IBM", "product": "ContextForge MCP Gateway"},
     [{"version": "1.0.0", "lessThanOrEqual": "1.1.1", "versionType": "semver", "status": "affected"}]),
    (STRANDSTOOLS, {"vendor": "AWS", "product": "strands-agents-tools"},
     [{"version": "0", "lessThan": "0.8.8", "versionType": "custom", "status": "affected"}]),
    (POWERSHELL, {"vendor": "IMRRD", "product": "powershell-mcp"}, [{"version": "< 0.5.3", "status": "affected"}]),
])
def test_g4_how_each_record_names_its_software(cve: str, names: dict[str, str], versions: list[dict[str, str]]) -> None:
    data = _g4_affected(cve)
    assert {key: data[key] for key in names} == names
    assert data["versions"] == versions
    assert not {"packageURL", "collectionURL", "repo"} & set(data)


@pytest.mark.parametrize(("cve", "metric", "score"), [
    (CLAWCODE, "cvssMetricV40", 8.4),               # no CVSS 3.1: HIGH from 4.0
    (CONTEXTFORGE_LLMCHAT, "cvssMetricV31", 4.9),
    (STRANDSTOOLS, "cvssMetricV31", 6.5),
    (POWERSHELL, "cvssMetricV31", 7.8),
])
def test_g4_each_records_score(cve: str, metric: str, score: float) -> None:
    (entry,) = _nvd(cve)["cve"]["metrics"][metric]
    assert entry["cvssData"]["baseScore"] == score
    if cve == CLAWCODE:
        assert "cvssMetricV31" not in _nvd(cve)["cve"]["metrics"]


@pytest.mark.parametrize("cve", [CLAWCODE, STRANDSTOOLS, POWERSHELL])
def test_g4_records_map_to_nothing_in_the_advisory_feed(cve: str) -> None:
    """No packageURL, collectionURL, package row or launch row names them, so `aak update`
    carries none of the three and only the pins report anything."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert nvd_feed.map_launch(_g4_affected(cve), nvd_feed.load_launch_map()) is None
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


def test_the_contextforge_record_maps_to_the_gateway_package() -> None:
    """Until 2026-12-24 nothing mapped IBM's record either; the reviewed row for IBM /
    ContextForge MCP Gateway now maps it to PyPI mcp-contextforge-gateway with IBM's range."""
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(CONTEXTFORGE_LLMCHAT), package_map) == [
        ("PyPI", "mcp-contextforge-gateway", "map")]
    (entry,) = nvd_feed.record_entries(_nvd(CONTEXTFORGE_LLMCHAT), package_map, nvd_feed.Tally(),
                                       nvd_feed.load_launch_map())
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": "1.1.1"}]


@pytest.mark.parametrize("rule_id", sorted(G4_PIN_RULES))
def test_g4_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic = G4_PIN_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert len(rule.adversa_references) == 1
    assert "STA-08" in rule.aicm_references
    assert rule.limitations.endswith("a lockfile entry keeps its line at any depth.")
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations


@pytest.mark.parametrize("rule_id", sorted(G4_PIN_RULES))
def test_g4_fixture_pair(rule_id: str) -> None:
    _cve, _severity, fixture, _mcp, _agentic = G4_PIN_RULES[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_g4_the_pin_rows() -> None:
    rows = [(p.rule_id, p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id in G4_PIN_RULES]
    assert rows == [
        (CONTEXTFORGE_LLMCHAT_PIN, ("mcp-contextforge-gateway",), (1, 1, 2), (1, 0, 0), (), True, "py"),
        (STRANDSTOOLS_PIN, ("strands-agents-tools",), (0, 8, 8), (0, 1, 0), (), True, "py"),
        (POWERSHELL_PIN, ("@imrrd/powershell-mcp",), (0, 5, 3), None, (), True, "js"),
        (POWERSHELL_PIN, ("powershell-mcp",), (0, 3, 2), None, (), True, "js"),
    ]


# ---- claw-code, CVE-2026-128115: no row ----------------------------------------------------


def test_clawcode_record_names_no_package_and_no_rule_cites_it() -> None:
    """Fluid Attacks names ultraworkers/claw-code by product alone; the Rust workspace is
    `publish = false`, crates.io's `claw-code` is another project, and there is no fixed release."""
    assert "configurations" not in _nvd(CLAWCODE)["cve"]
    assert not [rid for rid, rule in RULES.items() if CLAWCODE in rule.cve_references]


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "claw-code==0.2.3\n"),   # PyPI's is a Python Ollama REPL on its own 0.2.x line
    (".mcp.json", json.dumps({"mcpServers": {"s": {"command": "claw", "args": []}}})),
])
def test_clawcode_namesakes_are_not_reported_for_it(tmp_path: Path, name: str, text: str) -> None:
    findings = run_scan(_write(tmp_path, name, text)).findings
    assert not [f for f in findings if CLAWCODE in f.evidence]


# ---- IBM ContextForge LLM Chat, CVE-2026-136657 --------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("mcp-contextforge-gateway==0.9.0", False),        # LLM Chat with no URL check: the CRITICAL row's
    ("mcp-contextforge-gateway==1.0.0b1", True),       # a pre-release reads as 1.0.0
    ("mcp-contextforge-gateway==1.0.0rc1", True),      # no check yet, folds into 1.0.0
    ("mcp-contextforge-gateway==1.0.0", True),         # the check arrives, once, by name
    ("mcp-contextforge-gateway==1.0.7.post20260921", True),
    ("mcp-contextforge-gateway==1.1.0", True),
    ("mcp-contextforge-gateway==1.1.1", True),         # the last release IBM names
    ("mcp-contextforge-gateway==1.1.2", False),        # resolve_pinned_target on every connection
    ("mcp-contextforge-gateway", False),               # `latest` (1.1.2) is fixed
    ("mcp-contextforge-gateway>=1.1", True),
    ("mcp-contextforge-gateway>=1.1.2", False),
    ("mcp_contextforge_gateway==1.1.1", True),         # PEP 503 spelling
])
def test_contextforge_llmchat_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (CONTEXTFORGE_LLMCHAT_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_contextforge_releases_below_1_0_0_stay_with_the_critical_row(tmp_path: Path) -> None:
    ids = _pin_ids(_requirements(tmp_path, "mcp-contextforge-gateway==0.9.0"))
    assert CONTEXTFORGE_CRITICAL_PIN in ids and CONTEXTFORGE_LLMCHAT_PIN not in ids


def test_contextforge_1_1_1_fires_this_rule_alone(tmp_path: Path) -> None:
    """Of the rules up to this batch. The A2A team-scope rule of 2026-12-21 reports 1.1.1 too
    (tests/test_cve_batch_2026_12_21_contextforge_logfire.py)."""
    ids = _pin_ids(_requirements(tmp_path, "mcp-contextforge-gateway==1.1.1"))
    assert [i for i in ids if "CONTEXTFORGE" in i and i != "AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001"] == [CONTEXTFORGE_LLMCHAT_PIN]


def test_contextforge_lockfile_and_uvx_launch_are_judged(tmp_path: Path) -> None:
    assert CONTEXTFORGE_LLMCHAT_PIN in _pin_ids(_uv_lock(tmp_path / "a", "mcp-contextforge-gateway", "1.1.1"))
    assert CONTEXTFORGE_LLMCHAT_PIN in _pin_ids(_mcp(tmp_path / "b", "uvx", "mcp-contextforge-gateway==1.1.0"))
    assert CONTEXTFORGE_LLMCHAT_PIN not in _pin_ids(_package_json(tmp_path / "c", "mcp-contextforge-gateway", "1.1.1"))


def test_contextforge_older_rows_keep_their_floors() -> None:
    """The A2A team-scope rule of 2026-12-21 is a row of its own and moves none of these."""
    floors = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS
              if "mcp-contextforge-gateway" in p.names and p.rule_id != "AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001"}
    assert floors == {
        CONTEXTFORGE_CRITICAL_PIN: ((1, 0, 9), None),
        "AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001": ((1, 1, 0), (0, 7, 0)),
        "AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001": ((1, 1, 1), (0, 8, 0)),
        CONTEXTFORGE_LLMCHAT_PIN: ((1, 1, 2), (1, 0, 0)),
    }


def test_contextforge_image_row() -> None:
    (row,) = [p for p in container_image_pins._PINS if p.rule_id == CONTEXTFORGE_LLMCHAT_PIN]
    assert (row.image, row.floor, row.introduced, row.cves, row.floating_affected) == (
        "ghcr.io/ibm/mcp-context-forge", (1, 1, 2), (1, 0, 0), (CONTEXTFORGE_LLMCHAT,), False)


@pytest.mark.parametrize(("image", "fires"), [
    ("ghcr.io/ibm/mcp-context-forge:v0.9.0", False),
    ("ghcr.io/ibm/mcp-context-forge:0.9.0", False),
    ("ghcr.io/ibm/mcp-context-forge:v1.0.0-RC1", True),    # reads as 1.0.0
    ("ghcr.io/ibm/mcp-context-forge:v1.0.0-RC2", True),
    ("ghcr.io/ibm/mcp-context-forge:v1.0.0", True),
    ("ghcr.io/ibm/mcp-context-forge:v1.0.11", True),
    ("ghcr.io/ibm/mcp-context-forge:v1.1.1", True),
    ("ghcr.io/ibm/mcp-context-forge:v1.1.2", False),
    ("ghcr.io/ibm/mcp-context-forge:latest", False),       # the v1.1.2 digest on 2026-12-02
    ("ghcr.io/ibm/mcp-context-forge", False),
    ("ghcr.io/ibm/mcp-context-forge:1.1", False),           # floats to 1.1.2
    ("ghcr.io/ibm/mcp-context-forge-ui:v1.1.1", False),     # another image
])
def test_contextforge_llmchat_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (CONTEXTFORGE_LLMCHAT_PIN in _image_ids(_compose(tmp_path, image))) is fires


def test_contextforge_docker_run_in_an_mcp_config(tmp_path: Path) -> None:
    root = _mcp(tmp_path, "docker", "run", "-i", "--rm", "ghcr.io/ibm/mcp-context-forge:v1.1.1")
    assert CONTEXTFORGE_LLMCHAT_PIN in _image_ids(root)


# ---- Strands Agents Tools, CVE-2026-137930 -------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("strands-agents-tools==0.0.1", False),     # a placeholder with no tools
    ("strands-agents-tools==0.1.0", True),      # http_request, X-API-Key, redirects on
    ("strands-agents-tools==0.2.23", True),     # no allowlist yet: the same redirect
    ("strands-agents-tools==0.3.0", True),      # HTTP_REQUEST_TOKEN_CONFIG arrives
    ("strands-agents-tools==0.8.7", True),      # the last affected release
    ("strands-agents-tools==0.8.8", False),     # _SafeRedirectSession
    ("strands-agents-tools==0.8.9", False),
    ("strands-agents-tools==0.9.0", False),     # `latest`, deprecated: http_request raises ImportError
    ("strands-agents-tools", False),            # a stated version is required
    ("strands-agents-tools<0.9", True),
    ("strands-agents-tools>=0.8.8", False),
    ("strands_agents_tools==0.8.7", True),      # PEP 503 spelling
    ("strands-agents==1.20.0", False),          # the SDK is not this package
])
def test_strandstools_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (STRANDSTOOLS_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_strandstools_lockfile_is_judged_and_npm_is_not(tmp_path: Path) -> None:
    assert STRANDSTOOLS_PIN in _pin_ids(_uv_lock(tmp_path / "a", "strands-agents-tools", "0.8.7"))
    # npm's strands-agents-tools is another author's 0.0.1 placeholder
    assert STRANDSTOOLS_PIN not in _pin_ids(_package_json(tmp_path / "b", "strands-agents-tools", "0.0.1"))


# ---- PowerShell MCP, CVE-2026-137184 -------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.3.2", True),        # the first scoped release
    ("0.4.2", True),
    ("0.5.2", True),        # the last affected release
    ("0.5.3", False),       # credentials over stdin
    ("0.9.1", False),       # `latest` on 2026-12-02
    ("latest", False),
    ("^0.5.2", True),       # admits 0.5.2
    ("^0.5.3", False),
])
def test_powershell_scoped_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (POWERSHELL_PIN in _pin_ids(_package_json(tmp_path, "@imrrd/powershell-mcp", version))) is fires


@pytest.mark.parametrize(("version", "fires"), [
    ("0.3.0", True),        # the first unscoped release: the server code itself
    ("0.3.1", True),
    ("0.3.2", False),       # a shim importing @imrrd/powershell-mcp ^0.5.2; the advisory lists it
    ("latest", False),
    ("^0.3.0", True),
])
def test_powershell_unscoped_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (POWERSHELL_PIN in _pin_ids(_package_json(tmp_path, "powershell-mcp", version))) is fires


def test_powershell_unscoped_shim_with_a_locked_scoped_0_5_2_is_reported_once(tmp_path: Path) -> None:
    _write(tmp_path, "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"powershell-mcp": "0.3.2"}},
                     "node_modules/powershell-mcp": {"version": "0.3.2"},
                     "node_modules/@imrrd/powershell-mcp": {"version": "0.5.2"}}}, indent=2))
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(tmp_path)[0] if f.rule_id == POWERSHELL_PIN]
    assert "@imrrd/powershell-mcp" in finding.evidence and "0.5.2" in finding.evidence


@pytest.mark.parametrize(("command", "args", "fires"), [
    ("npx", ["-y", "@imrrd/powershell-mcp@0.5.2"], True),
    ("npx", ["-y", "@imrrd/powershell-mcp@0.5.3"], False),
    ("npx", ["-y", "@imrrd/powershell-mcp"], False),
    ("npx", ["-y", "powershell-mcp@0.3.1"], True),
    ("npx", ["-y", "powershell-mcp"], False),     # 0.3.2 today, which runs scoped 0.5.3
    ("powershell-mcp", [], False),                # the bin, run by name: no version
])
def test_powershell_mcp_config_launches(tmp_path: Path, command: str, args: list[str], fires: bool) -> None:
    assert (POWERSHELL_PIN in _pin_ids(_mcp(tmp_path, command, *args))) is fires


def test_powershell_lockfile_is_judged(tmp_path: Path) -> None:
    assert POWERSHELL_PIN in _pin_ids(_npm_lock(tmp_path, "@imrrd/powershell-mcp", "0.5.2"))


def test_powershell_pypi_namesake_is_not_judged(tmp_path: Path) -> None:
    """PyPI's powershell-mcp (1.0.x) is datamaster's, another project."""
    assert POWERSHELL_PIN not in _pin_ids(_requirements(tmp_path, "powershell-mcp==1.0.5"))
    assert POWERSHELL_PIN not in _pin_ids(_mcp(tmp_path, "uvx", "powershell-mcp==1.0.0"))


# ---- Plugged.in, Agent Zero and Kimi Code (CVE-2026-137186, -138389, -139889) --------------

PLUGGEDIN_PIN = "AAK-MCP-PLUGGEDIN-CVE-2026-137186-001"
AGENTZERO_PIN = "AAK-AGENTZERO-CVE-2026-138389-001"
KIMICODE_PIN = "AAK-KIMICODE-CVE-2026-139889-001"
KIMICODE_TRUST_PIN = "AAK-MCP-KIMICODE-CVE-2026-95660-001"
PLUGGEDIN, AGENTZERO, KIMICODE = "CVE-2026-137186", "CVE-2026-138389", "CVE-2026-139889"

G5_RULES: dict[str, tuple[str, Severity, str, list[str], list[str], str]] = {
    PLUGGEDIN_PIN: (PLUGGEDIN, Severity.HIGH, "cve-2026-137186-pluggedin", ["MCP05:2025", "MCP04:2025"],
                    ["ASI04", "ASI05"], "ADV-INJECT-01"),
    AGENTZERO_PIN: (AGENTZERO, Severity.HIGH, "cve-2026-138389-agent-zero", [], ["ASI03", "ASI04"], "ADV-SUPPLY-04"),
    KIMICODE_PIN: (KIMICODE, Severity.MEDIUM, "cve-2026-139889-kimi-code", [], ["ASI02", "ASI04"], "ADV-SUPPLY-04"),
}


# Records a later batch added to one of these rules, after the rule's own.
JOINED_LATER: dict[str, tuple[str, ...]] = {AGENTZERO_PIN: ("CVE-2026-143808",)}


def _g5_affected(cve: str) -> dict[str, Any]:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    return data


def _g5_image_ids(tmp_path: Path, image: str) -> list[str]:
    return _image_ids(_compose(tmp_path, image))


@pytest.mark.parametrize(("cve", "opening"), [
    (PLUGGEDIN, "pluggedin-app is a self-hostable web interface for managing Model Context Protocol servers. Prior to 4.0.0"),
    (AGENTZERO, "A vulnerability was detected in agent0ai agent-zero up to 2.16."),
    (KIMICODE, "A vulnerability was identified in Moonshot AI Kimi Code up to 2.5.2."),
])
def test_g5_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "names"), [
    (PLUGGEDIN, {"vendor": "VeriTeknik", "product": "pluggedin-app", "versions": [{"version": "< 4.0.0", "status": "affected"}]}),
    (AGENTZERO, {"vendor": "agent0ai", "product": "agent-zero", "cpes": ["cpe:2.3:a:agent-zero:agent-zero:*:*:*:*:*:*:*:*"]}),
    (KIMICODE, {"vendor": "Moonshot AI", "product": "Kimi Code", "cpes": ["cpe:2.3:a:moonshot_ai:kimi_code:*:*:*:*:*:*:*:*"],
                "versions": [{"version": "2.5.0", "status": "affected"}, {"version": "2.5.1", "status": "affected"},
                             {"version": "2.5.2", "status": "affected"}]}),
])
def test_g5_how_each_record_names_its_software(cve: str, names: dict[str, Any]) -> None:
    data = _g5_affected(cve)
    assert {key: data[key] for key in names} == names
    assert not {"repo", "packageURL", "collectionURL"} & set(data)


def test_g5_the_agent_zero_record_lists_two_part_releases() -> None:
    listed = [(v["version"], v["status"]) for v in _g5_affected(AGENTZERO)["versions"]]
    assert listed == [(f"2.{minor}", "affected") for minor in range(17)]


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (PLUGGEDIN, "cvssMetricV40", 8.7, "HIGH"),
    (AGENTZERO, "cvssMetricV31", 7.3, "HIGH"),
    (KIMICODE, "cvssMetricV31", 5.3, "MEDIUM"),
])
def test_g5_each_records_cvss(cve: str, metric: str, score: float, severity: str) -> None:
    metrics = _nvd(cve)["cve"]["metrics"]
    (entry,) = metrics[metric]
    assert (entry["cvssData"]["baseScore"], entry["cvssData"]["baseSeverity"]) == (score, severity)
    if cve == PLUGGEDIN:
        assert "cvssMetricV31" not in metrics  # GitHub's CNA scored it in 4.0 alone


@pytest.mark.parametrize("cve", [PLUGGEDIN, AGENTZERO, KIMICODE])
def test_g5_the_records_map_to_no_package_and_no_launch_row(cve: str) -> None:
    """None names a packageURL, a collectionURL or a reviewed row, so `aak update` carries
    none of them and only the new pins report anything."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert nvd_feed.map_launch(_g5_affected(cve), nvd_feed.load_launch_map()) is None
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


def test_g5_a_launch_row_could_not_carry_the_agent_zero_record() -> None:
    """Its releases are two-part (`2.16`), which the feed's version order does not read, so a
    launch row naming agent0ai/agent-zero would map the record and build no entry. That is
    why Agent Zero gets an image pin rather than a row for AAK-KNOWN-VULN-002."""
    assert nvd_feed.cna_ranges(_g5_affected(AGENTZERO), advisory_feed.LAUNCH) == ([], [])


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(G5_RULES))
def test_g5_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic, adversa = G5_RULES[rule_id]
    rule = RULES[rule_id]
    # CVE-2026-143808 joined the Agent Zero rule on 2026-12-04 (tests/test_cve_batch_2026_12_04_agents.py).
    assert rule.cve_references == [cve, *JOINED_LATER.get(rule_id, ())]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references


def test_g5_the_kimi_code_limitation_ends_with_the_manifest_caps() -> None:
    limitations = RULES[KIMICODE_PIN].limitations
    assert limitations.endswith("a lockfile entry keeps its line at any depth.")
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


@pytest.mark.parametrize("rule_id", [PLUGGEDIN_PIN, AGENTZERO_PIN])
def test_g5_the_image_limitations_end_like_their_neighbours(rule_id: str) -> None:
    assert RULES[rule_id].limitations.endswith(
        "and mirrors under another registry are not matched, and commented-out lines are skipped.")


@pytest.mark.parametrize("rule_id", sorted(G5_RULES))
def test_g5_fixture_pair(rule_id: str) -> None:
    fixture = G5_RULES[rule_id][2]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_g5_the_image_rows() -> None:
    rows = {p.rule_id: p for p in container_image_pins._PINS if p.rule_id in (PLUGGEDIN_PIN, AGENTZERO_PIN)}
    assert {rid: (p.image, p.floor, p.introduced, p.floating_affected, p.cves, p.suffix)
            for rid, p in rows.items()} == {
        PLUGGEDIN_PIN: ("veriteknik/pluggedin", (4, 0, 0), None, True, (PLUGGEDIN,), None),
        AGENTZERO_PIN: ("agent0ai/agent-zero", (2, 17, 0), None, True, (AGENTZERO, *JOINED_LATER[AGENTZERO_PIN]),
                        None),
    }


def test_g5_the_kimi_code_pin_row() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == KIMICODE_PIN]
    assert (row.names, row.floor, row.introduced, row.also, row.requires_version, row.ecosystem) == (
        ("@moonshot-ai/kimi-code",), None, (0, 29, 0), (), False, "js")


# ---- Plugged.in, CVE-2026-137186 ------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("veriteknik/pluggedin:v2.10.3", True),         # the oldest version tag on Docker Hub (arm64 only)
    ("veriteknik/pluggedin:v2.16.0", True),
    ("veriteknik/pluggedin:2.19.0", True),
    ("veriteknik/pluggedin:2.20.0", True),          # the newest; nothing from 3.0.0 on was pushed there
    ("veriteknik/pluggedin:2.20", True),            # a two-part tag, its whole line below 4.0.0
    ("veriteknik/pluggedin:1.12.0", True),          # a 2.19.0-era build (label 3a2fc280) under that number
    ("veriteknik/pluggedin:latest", True),          # the 1.12.0 digest on 2026-12-02
    ("veriteknik/pluggedin", True),
    ("veriteknik/pluggedin:2", False),              # one part: states no version
    ("veriteknik/pluggedin:4.0.0", False),          # the fix (not on Docker Hub)
    ("docker.io/veriteknik/pluggedin:2.20.0", False),
    ("ghcr.io/veriteknik/pluggedin-app:v4.0.0", False),   # where the fixed releases ship
    ("ghcr.io/veriteknik/pluggedin-app:latest", False),
])
def test_g5_pluggedin_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (PLUGGEDIN_PIN in _g5_image_ids(tmp_path, image)) is fires


def test_g5_pluggedin_docker_run_in_an_mcp_config(tmp_path: Path) -> None:
    assert PLUGGEDIN_PIN in _image_ids(_mcp(tmp_path, "docker", "run", "-d", "veriteknik/pluggedin:2.20.0"))


def test_g5_pluggedin_npm_name_is_not_judged(tmp_path: Path) -> None:
    """npm has no `pluggedin-app` (the repository's package.json is private)."""
    findings = run_scan(_package_json(tmp_path, "pluggedin-app", "3.3.0")).findings
    assert PLUGGEDIN_PIN not in {f.rule_id for f in findings}


# ---- Agent Zero, CVE-2026-138389 ------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("agent0ai/agent-zero:v0.9.1.2", True),         # the oldest image: the same fail-open in run_ui.py
    ("agent0ai/agent-zero:v0.9.8.3", True),         # four parts read as the first three
    ("agent0ai/agent-zero:v1.1", True),
    ("agent0ai/agent-zero:v1.20", True),
    ("agent0ai/agent-zero:v2.0", True),             # the CNA's first listed release
    ("agent0ai/agent-zero:v2.16", True),            # its last, and the newest release
    ("agent0ai/agent-zero:latest", True),           # the v2.16 digest on 2026-12-02
    ("agent0ai/agent-zero", True),                  # the README's `docker run`
    ("agent0ai/agent-zero:v2.17", False),           # the next release: not reported, not claimed fixed
    ("agent0ai/agent-zero:v3", False),              # a branch build: states no version
    ("agent0ai/agent-zero:ready", False),
    ("agent0ai/agent-zero:${A0_VERSION}", False),
    ("docker.io/agent0ai/agent-zero:v2.16", False),
    ("frdel/agent-zero-run:latest", False),         # the earlier image name, not read
])
def test_g5_agent_zero_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (AGENTZERO_PIN in _g5_image_ids(tmp_path, image)) is fires


def test_g5_agent_zero_dockerfile_and_docker_run(tmp_path: Path) -> None:
    assert AGENTZERO_PIN in _image_ids(_write(tmp_path / "a", "Dockerfile", "FROM agent0ai/agent-zero:v2.16\n"))
    assert AGENTZERO_PIN in _image_ids(_mcp(tmp_path / "b", "docker", "run", "-d", "-p", "127.0.0.1:5080:80",
                                            "agent0ai/agent-zero"))


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "agent-zero==0.1.2\n"),     # PyPI's is an outbound voice agent framework
    ("package.json", json.dumps({"dependencies": {"agent-zero": "1.0.4"}})),  # npm's is Rosefalk/agent-zero
])
def test_g5_agent_zero_namesakes_are_not_reported(tmp_path: Path, name: str, text: str) -> None:
    findings = run_scan(_write(tmp_path, name, text)).findings
    assert not [f for f in findings if AGENTZERO in f.evidence or f.rule_id == AGENTZERO_PIN]


# ---- Kimi Code, CVE-2026-139889 -------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.28.1", False),          # no global [tools] section yet
    ("0.29.0", True),           # the section arrives, read over a config load that falls back to {}
    ("2.0.0", True),
    ("2.4.1", True),            # PR 4761 says the code is in 2.4.1 and earlier
    ("2.5.0", True),            # the CNA's three releases
    ("2.5.2", True),
    ("2.5.3", True),
    ("2.8.1", True),            # `latest` on 2026-12-02, unchanged
    ("2.9.0-canary.20261202020306-8bf8ba3", True),
    ("latest", True),           # no release is fixed, so a dist-tag resolves to an affected one
    ("*", True),
    ("^2.5.0", True),
    ("<0.29.0", False),         # admits nothing from 0.29.0
    ("~0.28.1", False),
])
def test_g5_kimi_code_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (KIMICODE_PIN in _pin_ids(_package_json(tmp_path, "@moonshot-ai/kimi-code", version))) is fires


def test_g5_kimi_code_npx_launch_and_lockfile(tmp_path: Path) -> None:
    assert KIMICODE_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@moonshot-ai/kimi-code"))
    assert KIMICODE_PIN in _pin_ids(_npm_lock(tmp_path / "b", "@moonshot-ai/kimi-code", "2.5.2"))
    assert KIMICODE_PIN not in _pin_ids(_npm_lock(tmp_path / "c", "@moonshot-ai/kimi-code", "0.28.1"))


def test_g5_kimi_code_beside_the_trust_prompt_rule(tmp_path: Path) -> None:
    """CVE-2026-95660's row (below 0.31.1) is another flaw: 0.29.0 to 0.31.0 fire both."""
    assert sorted(_pin_ids(_package_json(tmp_path / "a", "@moonshot-ai/kimi-code", "0.31.0"))) == [
        KIMICODE_PIN, KIMICODE_TRUST_PIN]
    assert _pin_ids(_package_json(tmp_path / "b", "@moonshot-ai/kimi-code", "0.31.1")) == [KIMICODE_PIN]


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "kimi-code==1.52.0\n"),                        # the Python CLI on PyPI
    ("requirements.txt", "kimi-cli==1.52.0\n"),
    ("package.json", json.dumps({"dependencies": {"kimi-code": "1.0.11"}})),  # npm's unscoped name: whitesmith's proxy
])
def test_g5_kimi_code_namesakes_are_not_judged(tmp_path: Path, name: str, text: str) -> None:
    assert KIMICODE_PIN not in _pin_ids(_write(tmp_path, name, text))


def test_g5_kimi_code_unversioned_evidence_says_no_release_is_fixed(tmp_path: Path) -> None:
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(_package_json(tmp_path, "@moonshot-ai/kimi-code", "*"))[0]
                  if f.rule_id == KIMICODE_PIN]
    assert "MoonshotAI/kimi-code PR 4761, is unmerged" in finding.evidence


# ---- codebase-memory-mcp, CVE-2026-114496, -114497 and -114499: read again ------------------

CBM_HIGH, CBM_MEDIUM = "AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001", "AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001"


@pytest.mark.parametrize(("cve", "said", "bound"), [
    ("CVE-2026-114496", "Prior to 0.9.0,", "< 0.9.0"),
    ("CVE-2026-114497", "Prior to 0.9.1-rc.1,", "< 0.9.1-rc.1"),
    ("CVE-2026-114499", "Prior to 0.10.0,", "< 0.10.0"),
])
def test_g5_the_codebase_memory_records_keep_their_own_fixes(cve: str, said: str, bound: str) -> None:
    """Only CVE-2026-114499's record says below 0.10.0; the order's summary gave that bound to all three."""
    record = _nvd(cve)["cve"]
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert said in text
    assert _g5_affected(cve)["versions"] == [{"version": bound, "status": "affected"}]


def test_g5_the_codebase_memory_rows_stand() -> None:
    rows = {p.rule_id: p.floor for p in mcp_cve_pins_2026_07._PINS if p.rule_id in (CBM_HIGH, CBM_MEDIUM)}
    assert rows == {CBM_HIGH: (0, 9, 0), CBM_MEDIUM: (0, 10, 0)}
    assert RULES[CBM_HIGH].cve_references == ["CVE-2026-114494", "CVE-2026-114495", "CVE-2026-114496"]
    assert RULES[CBM_MEDIUM].cve_references == ["CVE-2026-114499", "CVE-2026-114497"]


@pytest.mark.parametrize(("version", "expected"), [
    ("0.8.1", [CBM_HIGH, CBM_MEDIUM]),
    ("0.9.0", [CBM_MEDIUM]),             # CVE-2026-114496's fix; the matcher is still unbounded
    ("0.9.1-rc.1", [CBM_MEDIUM]),        # CVE-2026-114497's fix on npm; reads as 0.9.1
    ("0.10.0", []),
])
def test_g5_the_codebase_memory_rows_answer_the_records(tmp_path: Path, version: str, expected: list[str]) -> None:
    found = sorted(r for r in _pin_ids(_package_json(tmp_path, "codebase-memory-mcp", version))
                   if r in (CBM_HIGH, CBM_MEDIUM))
    assert found == sorted(expected)


@pytest.mark.parametrize("cve", ["CVE-2026-114496", "CVE-2026-114497", "CVE-2026-114499"])
def test_g5_each_codebase_memory_record_keeps_one_ledger_row(cve: str) -> None:
    """Their rows are in the 2026-11-26 section; a second row would re-date them on the
    latency page, so the 2026-12-02 section answers them in prose."""
    rows = [line for line in LEDGER.read_text(encoding="utf-8").splitlines() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1


# ---- the ledger -----------------------------------------------------------------------------

LEDGER_ROWS: dict[str, str] = {
    "CVE-2026-137189": "AAK-MCP-JUPYTER-CVE-2026-137189-001",
    "CVE-2026-40217": "AAK-MCP-LITELLM-CVE-2026-40217-001",
    "CVE-2026-140348": "AAK-MCP-AIUI-CVE-2026-140348-001",
    "CVE-2026-141591": "AAK-MCP-FETCHSERVER-CVE-2026-141591-001",
    "CVE-2025-65513": "AAK-MCP-FETCHSERVER-CVE-2026-141591-001",
    "CVE-2026-140133": "AAK-MCP-MCPUSE-CVE-2026-140133-001",
    "CVE-2026-140425": "AAK-HERMES-CVE-2026-140425-001",
    "CVE-2026-53869": "AAK-HERMES-CVE-2026-140425-001",
    "CVE-2026-140426": "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001",
    "CVE-2026-137187": "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001",
    "CVE-2026-137931": "AAK-MCP-AWSLSP-CVE-2026-137931-001",
    "CVE-2026-137932": "AAK-MCP-AWSLSP-CVE-2026-137931-001",
    "CVE-2026-137188": "AAK-MCP-PINEPAPER-CVE-2026-137188-001",
    "CVE-2026-102735": "AAK-MCP-K8S-CVE-2026-134817-001",
    "CVE-2026-128115": "**Out of scope**",
    "CVE-2026-136657": "AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001",
    "CVE-2026-137930": "AAK-STRANDSTOOLS-CVE-2026-137930-001",
    "CVE-2026-137184": "AAK-MCP-POWERSHELL-CVE-2026-137184-001",
    "CVE-2026-137186": "AAK-MCP-PLUGGEDIN-CVE-2026-137186-001",
    "CVE-2026-138389": "AAK-AGENTZERO-CVE-2026-138389-001",
    "CVE-2026-139889": "AAK-KIMICODE-CVE-2026-139889-001",
}
READ_AGAIN = ("CVE-2026-114496", "CVE-2026-114497", "CVE-2026-114499")
NEW_RULES = frozenset(v for v in LEDGER_ROWS.values() if v.startswith("AAK-")) - {"AAK-MCP-K8S-CVE-2026-134817-001"}


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    start = text.index("\n## 2026-12-02 ")
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "says"), sorted(LEDGER_ROWS.items()))
def test_every_record_has_one_ledger_row(cve: str, says: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("| not filed |") and says in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(LEDGER_ROWS)


def test_the_covered_rows_do_not_say_out_of_scope() -> None:
    for row in _ledger_section_rows():
        if not row.startswith("| CVE-2026-128115 "):
            assert "out of scope" not in row.lower()


@pytest.mark.parametrize("cve", READ_AGAIN)
def test_the_records_read_again_are_answered_in_prose_with_no_second_row(cve: str) -> None:
    """Their rows are in the 2026-11-26 section; a row here would re-date them on the latency page."""
    assert not [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert cve in _ledger_section()


@pytest.mark.parametrize("cve", sorted(LEDGER_ROWS) + list(READ_AGAIN))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h]


@pytest.mark.parametrize(("cve", "rule_id"), sorted((c, r) for c, r in LEDGER_ROWS.items() if r.startswith("AAK-")))
def test_each_covering_rule_names_its_record(cve: str, rule_id: str) -> None:
    assert cve in RULES[rule_id].cve_references


def test_the_title_counts_the_new_rules() -> None:
    assert len(NEW_RULES) == 16 and all(rule_id in RULES for rule_id in NEW_RULES)
    assert _ledger_section().splitlines()[1].endswith(", 16 new rules")
    assert {rule_id for line in _ledger_section_rows() if "**New " in line
            for rule_id in NEW_RULES if f"`{rule_id}`" in line} == NEW_RULES


def test_the_section_sits_above_the_2026_11_30_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    assert text.index("\n## 2026-12-02 ") < text.index("\n## 2026-11-30 ")
