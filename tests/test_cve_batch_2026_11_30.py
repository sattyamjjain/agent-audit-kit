"""2026-11-30 intake: five agent records published on 28 and 29 Nov 2026.

CVE-2026-138167 (the OpenHands agent server's settings fallback) is a presence-only PyPI pin
on `openhands-agent-server`, since its fix is unmerged; CVE-2026-138328 (cc-connect's WPS
Agentspace adapter) is an npm pin whose fix is a pre-release, which the pin table reads as its
release. CVE-2026-138443 (AgentDock's `/context`) names its Go module by packageURL and reaches
the AgentDock launch row #1300 wrote for CVE-2026-138077 by vendor and product, so both
records are measured on that row. CVE-2026-138332 (xlang-ai OpenAgents) names a commit and no
artifact a project can declare or launch, so it gets no row. Ranges were read in the wheels,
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
from agent_audit_kit.malicious_feed import version_order
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import agent_server_noauth, mcp_cve_pins_2026_07
from agent_audit_kit.scanners._versions import parse_range

OPENHANDS_PIN = "AAK-OPENHANDS-CVE-2026-138167-001"
CCCONNECT_PIN = "AAK-CCCONNECT-CVE-2026-138328-001"
KNOWN, KNOWN_LAUNCH = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002"
OPENHANDS, AGENTDOCK_CONTEXT, AGENTDOCK_RUNTIME, CCCONNECT, OPENAGENTS = (
    "CVE-2026-138167", "CVE-2026-138443", "CVE-2026-138077", "CVE-2026-138328", "CVE-2026-138332")

HERE = Path(__file__).parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = HERE.parent / "CHANGELOG.cves.md"

PIN_RULES: dict[str, tuple[str, Severity, str, list[str]]] = {
    OPENHANDS_PIN: (OPENHANDS, Severity.MEDIUM, "cve-2026-138167-openhands-agent-server", ["ASI02", "ASI04"]),
    CCCONNECT_PIN: (CCCONNECT, Severity.MEDIUM, "cve-2026-138328-cc-connect", ["ASI03", "ASI04"]),
}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _affected(cve: str) -> dict[str, Any]:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    return data


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(root: Path, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {"cc-connect": version}}, indent=2))


def _compose_text(image: str) -> str:
    return f"services:\n  s:\n    image: {image}\n"


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _cache(*cves: str) -> None:
    """The advisory feed `aak update` would cache after reading these records."""
    entries = [e for cve in cves for e in _entries(cve)]
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "t", "source": "test", "entries": [],
        "nvd": [e for e in entries if e["ecosystem"] != advisory_feed.LAUNCH],
        "launch": [e for e in entries if e["ecosystem"] == advisory_feed.LAUNCH],
    }), encoding="utf-8")


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (OPENHANDS, "A vulnerability was found in OpenHands software-agent-sdk up to 1.64.1."),
    (AGENTDOCK_CONTEXT, "uvwt agentdock through 1.2.0 contains a missing authentication vulnerability in the GET"),
    (CCCONNECT, "A vulnerability was found in chenhg5 cc-connect up to 1.5.1-beta.3."),
    (OPENAGENTS, "A weakness has been identified in xlang-ai OpenAgents up to ff2e46440699af1324eb25655b622c4a"),
])
def test_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "names"), [
    (OPENHANDS, {"vendor": "OpenHands", "product": "software-agent-sdk",
                 "cpes": ["cpe:2.3:a:openhands:software-agent-sdk:*:*:*:*:*:*:*:*"]}),
    (AGENTDOCK_CONTEXT, {"vendor": "uvwt", "product": "agentdock", "packageURL": "pkg:golang/github.com/uvwt/agentdock"}),
    (CCCONNECT, {"vendor": "chenhg5", "product": "cc-connect", "cpes": ["cpe:2.3:a:chenhg5:cc-connect:*:*:*:*:*:*:*:*"]}),
    (OPENAGENTS, {"vendor": "xlang-ai", "product": "OpenAgents", "cpes": ["cpe:2.3:a:xlang-ai:openagents:*:*:*:*:*:*:*:*"]}),
])
def test_how_each_record_names_its_software(cve: str, names: dict[str, Any]) -> None:
    data = _affected(cve)
    assert {key: data[key] for key in names} == names
    assert "repo" not in data and "collectionURL" not in data


@pytest.mark.parametrize(("cve", "listed"), [
    (OPENHANDS, [("1.64.0", "affected"), ("1.64.1", "affected")]),
    (CCCONNECT, [("1.5.1-beta.0", "affected"), ("1.5.1-beta.1", "affected"), ("1.5.1-beta.2", "affected"),
                 ("1.5.1-beta.3", "affected"), ("1.5.1-beta.4", "unaffected")]),
    (OPENAGENTS, [("ff2e46440699af1324eb25655b622c4a131265bb", "affected")]),
])
def test_the_versions_each_vuldb_record_lists(cve: str, listed: list[tuple[str, str]]) -> None:
    assert [(v["version"], v["status"]) for v in _affected(cve)["versions"]] == listed


def test_the_agentdock_context_record_is_a_range_through_1_2_0() -> None:
    assert _affected(AGENTDOCK_CONTEXT)["versions"] == [
        {"version": "0", "status": "affected", "versionType": "semver", "lessThanOrEqual": "1.2.0"}]
    assert _affected(AGENTDOCK_CONTEXT)["defaultStatus"] == "unaffected"


@pytest.mark.parametrize(("cve", "score", "severity"), [
    (OPENHANDS, 5.3, "MEDIUM"), (AGENTDOCK_CONTEXT, 3.1, "LOW"), (CCCONNECT, 6.3, "MEDIUM"), (OPENAGENTS, 7.3, "HIGH"),
])
def test_each_records_cvss_3_1_score(cve: str, score: float, severity: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, severity)


@pytest.mark.parametrize("cve", [OPENHANDS, CCCONNECT, OPENAGENTS])
def test_the_cpe_only_records_map_to_nothing(cve: str) -> None:
    """No package row, packageURL or launch row names these three, so `aak update` carries
    none of them and only the pins (for two of them) report anything."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert nvd_feed.map_launch(_affected(cve), nvd_feed.load_launch_map()) is None
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


# ---- the rules and their fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(PIN_RULES))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, agentic = PIN_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == []  # neither flaw is on an MCP surface
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == ["ADV-SUPPLY-04"]
    assert "STA-08" in rule.aicm_references
    assert rule.limitations.endswith("a lockfile entry keeps its line at any depth.")
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations


@pytest.mark.parametrize("rule_id", sorted(PIN_RULES))
def test_fixture_pair(rule_id: str) -> None:
    _cve, _severity, fixture, _agentic = PIN_RULES[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_the_pin_rows() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in PIN_RULES}
    assert {rid: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for rid, p in rows.items()} == {
        OPENHANDS_PIN: (("openhands-agent-server",), None, (1, 20, 1), (), False, "py"),
        CCCONNECT_PIN: (("cc-connect",), (1, 5, 2), (1, 5, 0), (), True, "js"),
    }


# ---- OpenHands agent server, CVE-2026-138167 ------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("openhands-agent-server==1.0.0a6", False),     # the PyPI line's start: no persisted settings
    ("openhands-agent-server==1.20.0", False),      # still none
    ("openhands-agent-server==1.20.1", True),       # persistence/store.py and the fallback arrive
    ("openhands-agent-server==1.59.0", True),       # where issue #6370 confirmed it
    ("openhands-agent-server==1.64.0", True),       # the CNA's two releases
    ("openhands-agent-server==1.64.1", True),
    ("openhands-agent-server==1.65.0", True),       # `latest` on 2026-11-30, still unfixed
    ("openhands-agent-server", True),               # resolves to an affected release
    ("openhands_agent_server>=1.60", True),         # PEP 503 name, a range
    ("openhands-agent-server<1.20", False),         # admits nothing from 1.20.1
    ("openhands-agent-server[all]==1.64.1", True),
])
def test_openhands_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (OPENHANDS_PIN in _pin_ids(_write(tmp_path, "requirements.txt", line + "\n"))) is fires


@pytest.mark.parametrize("name", ["openhands-sdk", "openhands-tools", "openhands-workspace"])
def test_the_sibling_distributions_are_not_read(tmp_path: Path, name: str) -> None:
    """Their 1.64.1 wheels hold no `agent_server/persistence/store.py`."""
    assert OPENHANDS_PIN not in _pin_ids(_write(tmp_path, "requirements.txt", f"{name}==1.64.1\n"))


def test_openhands_npm_manifest_is_not_judged(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"openhands-agent-server": "1.64.1"}}))
    assert OPENHANDS_PIN not in _pin_ids(root)


def test_openhands_lockfile_entry_is_judged(tmp_path: Path) -> None:
    _write(tmp_path, "uv.lock", 'version = 1\n\n[[package]]\nname = "openhands-agent-server"\nversion = "1.64.1"\n'
           'source = { registry = "https://pypi.org/simple" }\n')
    assert OPENHANDS_PIN in _pin_ids(tmp_path)


def test_openhands_unversioned_evidence_says_no_release_is_fixed(tmp_path: Path) -> None:
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(_write(tmp_path, "requirements.txt",
                                                                "openhands-agent-server\n"))[0]
                  if f.rule_id == OPENHANDS_PIN]
    assert "states no version AAK can read" in finding.evidence and "PR #6435, is unmerged" in finding.evidence


def test_the_agent_server_noauth_floor_is_not_moved() -> None:
    """AAK-AGENT-SERVER-NOAUTH-001 is CVE-2026-112346's, fixed in 1.52.0, a different flaw."""
    assert agent_server_noauth.FIXED == "1.52.0"
    assert agent_server_noauth._DISTRIBUTIONS == frozenset({"openhands-workspace", "openhands-sdk"})
    assert RULES["AAK-AGENT-SERVER-NOAUTH-001"].cve_references == ["CVE-2026-112346"]


# ---- cc-connect, CVE-2026-138328 ------------------------------------------------------------


def test_npm_orders_the_beta_line_and_the_pin_table_folds_it() -> None:
    """npm's own order puts 1.5.1-beta.3 below 1.5.1-beta.4 below 1.5.1; the pin table reads a
    pre-release as its release triple, so all three are (1, 5, 1). That is why the row's floor is
    1.5.2: a 1.5.1 floor would clear every release the record lists."""
    order = [version_order("npm", v) for v in ("1.5.0", "1.5.1-beta.3", "1.5.1-beta.4", "1.5.1", "1.5.2")]
    assert order == sorted(order) and len(set(map(str, order))) == 5
    assert {parse_range(v, "npm") for v in ("1.5.1-beta.3", "1.5.1-beta.4", "1.5.1")} == {(((1, 5, 1), (1, 5, 2)),)}
    assert parse_range("1.5.0-beta.2", "npm") == parse_range("1.5.0", "npm")


@pytest.mark.parametrize(("version", "fires"), [
    ("1.4.1", False),           # the newest release before the 1.5.0 line
    ("1.5.0-beta.1", True),     # no adapter yet, but reads as 1.5.0: the lower fold
    ("1.5.0-beta.2", True),     # the same
    ("1.5.0-beta.3", True),     # the WPS Agentspace adapter arrives
    ("1.5.0", True),
    ("1.5.1-beta.1", True),     # the record's releases
    ("1.5.1-beta.3", True),     # the last affected one
    ("1.5.1-beta.4", True),     # the fix, which reads as 1.5.1: the upper fold
    ("1.5.2-beta.1", False),
    ("1.5.2", False),           # the first release this row clears
    ("1.5.4", False),           # `latest` on 2026-11-30
    ("latest", False),          # a dist-tag states no version, and one is required
    ("beta", False),
    ("^1.5.0", True),           # admits 1.5.0
    ("~1.5.1-beta.3", True),
    ("^1.5.2", False),
])
def test_cc_connect_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (CCCONNECT_PIN in _pin_ids(_package_json(tmp_path, version))) is fires


def test_cc_connect_with_no_version_is_not_reported(tmp_path: Path) -> None:
    root = _write(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"c": {"command": "npx", "args": ["-y", "cc-connect"]}}}))
    assert CCCONNECT_PIN not in _pin_ids(root)


def test_cc_connect_npx_launch_and_lockfile_are_judged(tmp_path: Path) -> None:
    _write(tmp_path / "a", ".mcp.json",
           json.dumps({"mcpServers": {"c": {"command": "npx", "args": ["-y", "cc-connect@1.5.1-beta.3"]}}}))
    assert CCCONNECT_PIN in _pin_ids(tmp_path / "a")
    _write(tmp_path / "b", "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"cc-connect": "1.5.1-beta.3"}},
                     "node_modules/cc-connect": {"version": "1.5.1-beta.3"}}}, indent=2))
    assert CCCONNECT_PIN in _pin_ids(tmp_path / "b")


def test_cc_connect_pypi_name_is_not_judged(tmp_path: Path) -> None:
    """PyPI has no `cc-connect`; the row is npm's."""
    assert CCCONNECT_PIN not in _pin_ids(_write(tmp_path, "requirements.txt", "cc-connect==1.5.0\n"))


# ---- AgentDock, CVE-2026-138443 and CVE-2026-138077 on the launch row -----------------------


def test_the_agentdock_launch_row_is_the_one_1300_wrote() -> None:
    rows = {(r.vendor, r.product): r for r in nvd_feed.load_launch_map()}
    assert rows[("uvwt", "agentdock")] == nvd_feed.LaunchRow(
        "uvwt", "agentdock", "github.com/uvwt/agentdock", (), (),
        ("ghcr.io/uvwt/agentdock", "agentdockio/agentdock"), "2026-11-29")


def test_the_golang_record_reaches_the_launch_row_by_vendor_and_product() -> None:
    """The record carries a packageURL and no `repo`, so `map_launch` falls through to its
    vendor and product, the row's own; the packageURL maps the Go module beside it."""
    row = nvd_feed.map_launch(_affected(AGENTDOCK_CONTEXT), nvd_feed.load_launch_map())
    assert row is not None and (row.vendor, row.product) == ("uvwt", "agentdock")
    assert nvd_feed.record_packages(_nvd(AGENTDOCK_CONTEXT), nvd_feed.load_package_map()) == [
        ("Go", "github.com/uvwt/agentdock", "packageURL")]
    tally = nvd_feed.Tally()
    nvd_feed.record_entries(_nvd(AGENTDOCK_CONTEXT), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map())
    assert (tally.mapped, tally.entries, tally.launch) == (1, 2, 1)


def test_the_two_agentdock_entries() -> None:
    by_kind = {e["ecosystem"]: e for e in _entries(AGENTDOCK_CONTEXT)}
    assert set(by_kind) == {"Go", advisory_feed.LAUNCH}
    for entry in by_kind.values():
        assert (entry["ranges"], entry["versions"], entry["fixed"], entry["severity"]) == (
            [{"introduced": "0", "last_affected": "1.2.0"}], [], [], "MEDIUM")  # CVSS 3.1 3.1 buckets to MEDIUM
    assert by_kind[advisory_feed.LAUNCH]["name"] == "uvwt/agentdock"
    assert by_kind[advisory_feed.LAUNCH]["match"]["images"] == ["ghcr.io/uvwt/agentdock", "agentdockio/agentdock"]
    (runtime,) = _entries(AGENTDOCK_RUNTIME)
    assert (runtime["name"], runtime["versions"], runtime["fixed"], runtime["severity"]) == (
        "uvwt/agentdock", ["1.1.0", "1.1.1"], [], "HIGH")


def _launch(tmp_path: Path, name: str, body: Any) -> dict[str, Severity]:
    text = body if isinstance(body, str) else json.dumps({"mcpServers": {"s": body}}, indent=2)
    found: dict[str, Severity] = {}
    for f in run_scan(_write(tmp_path, name, text)).findings:
        if f.rule_id == KNOWN_LAUNCH:
            (cve,) = [c for c in (AGENTDOCK_CONTEXT, AGENTDOCK_RUNTIME) if c in f.evidence]
            assert cve not in found
            found[cve] = f.severity
    return found


@pytest.mark.parametrize(("cve", "affected", "outside"), [
    (AGENTDOCK_CONTEXT, "ghcr.io/uvwt/agentdock:v1.2.0", "ghcr.io/uvwt/agentdock:v1.2.1"),
    (AGENTDOCK_RUNTIME, "agentdockio/agentdock:v1.1.1", "agentdockio/agentdock:v1.2.0"),
])
def test_a_cached_feed_holding_each_record_alone(tmp_path: Path, cve: str, affected: str, outside: str) -> None:
    _cache(cve)
    assert set(_launch(tmp_path / "a", "compose.yaml", _compose_text(affected))) == {cve}
    assert _launch(tmp_path / "b", "compose.yaml", _compose_text(outside)) == {}


# NVD scores the context record 3.1, so it reports at LOW, a launch AAK cannot read included.
L, M, H = Severity.LOW, Severity.MEDIUM, Severity.HIGH


@pytest.mark.parametrize(("name", "body", "expected"), [
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.2.0"), {AGENTDOCK_CONTEXT: L}),   # "through 1.2.0"
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.2.0"), {AGENTDOCK_CONTEXT: L}),
    ("compose.yaml", _compose_text("docker.io/agentdockio/agentdock:v1.2.0"), {AGENTDOCK_CONTEXT: L}),
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.1.1"), {AGENTDOCK_CONTEXT: L, AGENTDOCK_RUNTIME: H}),
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.1.0"), {AGENTDOCK_CONTEXT: L, AGENTDOCK_RUNTIME: H}),
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.0.1"), {AGENTDOCK_CONTEXT: L}),
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.1.0-rc.2"), {AGENTDOCK_CONTEXT: L}),
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v0.4.0"), {AGENTDOCK_CONTEXT: L}),  # GHCR's first image
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.2.1"), {}),   # no such release on 2026-11-30
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:latest"), {AGENTDOCK_CONTEXT: L, AGENTDOCK_RUNTIME: M}),
    ("compose.yaml", _compose_text("agentdockio/agentdock:dev-v1.2.0"), {AGENTDOCK_CONTEXT: L, AGENTDOCK_RUNTIME: M}),
    (".mcp.json", {"command": "docker", "args": ["run", "-d", "-p", "8765:8765", "ghcr.io/uvwt/agentdock:v1.2.0"]},
     {AGENTDOCK_CONTEXT: L}),
    (".mcp.json", {"url": "http://127.0.0.1:8765/mcp"}, {}),               # the README's form starts nothing
])
def test_both_agentdock_records_on_the_launch_row(tmp_path: Path, name: str, body: Any,
                                                   expected: dict[str, Severity]) -> None:
    _cache(AGENTDOCK_CONTEXT, AGENTDOCK_RUNTIME)
    assert _launch(tmp_path, name, body) == expected


def test_the_context_records_evidence_names_its_last_affected_release(tmp_path: Path) -> None:
    _cache(AGENTDOCK_CONTEXT)
    (finding,) = [f for f in run_scan(_write(tmp_path, "compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.2.0")))
                  .findings if f.rule_id == KNOWN_LAUNCH]
    assert "launches uvwt/agentdock v1.2.0, which CVE-2026-138443" in finding.evidence
    assert "the advisory lists no fixed release, and 1.2.0 as the last affected one" in finding.evidence


@pytest.mark.parametrize(("version", "reported"), [("v1.2.0", True), ("v1.0.1", True), ("v1.2.1", False)])
def test_the_go_module_entry_reads_a_go_mod(tmp_path: Path, version: str, reported: bool) -> None:
    _cache(AGENTDOCK_CONTEXT)
    root = _write(tmp_path, "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire github.com/uvwt/agentdock {version}\n")
    found = [f for f in run_scan(root).findings if f.rule_id == KNOWN]
    assert bool(found) is reported
    if reported:
        assert AGENTDOCK_CONTEXT in found[0].evidence and found[0].line_number == 5


@pytest.mark.parametrize("image", ["ghcr.io/uvwt/agentdock:v1.2.0", "agentdockio/agentdock:v1.1.1"])
def test_without_the_cached_feed_agentdock_reports_nothing(tmp_path: Path, image: str) -> None:
    """The bundled feed carries neither record: `aak update` brings them."""
    found = {f.rule_id for f in run_scan(_write(tmp_path, "compose.yaml", _compose_text(image))).findings}
    assert KNOWN_LAUNCH not in found


# ---- xlang-ai OpenAgents, CVE-2026-138332: no row -------------------------------------------


def test_the_openagents_record_names_a_commit_that_no_range_reads() -> None:
    assert nvd_feed.cna_ranges(_affected(OPENAGENTS), "PyPI") == ([], [])


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "openagents==0.9.3.post20\n"),    # PyPI's is openagents-org/openagents
    ("package.json", json.dumps({"dependencies": {"real-agents": "0.5.0"}})),  # npm's is another project
])
def test_openagents_namesakes_are_not_reported_for_it(tmp_path: Path, name: str, text: str) -> None:
    findings = run_scan(_write(tmp_path, name, text)).findings
    assert not [f for f in findings
                if OPENAGENTS in f.evidence or OPENAGENTS in getattr(RULES.get(f.rule_id), "cve_references", [])]


# ---- the ledger -----------------------------------------------------------------------------


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    start = text.index("\n## 2026-11-30 ")
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _section_rows() -> list[str]:
    return [line for line in _section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "says"), [
    (OPENHANDS, OPENHANDS_PIN),
    (AGENTDOCK_CONTEXT, "**Launch row**"),
    (CCCONNECT, CCCONNECT_PIN),
    (OPENAGENTS, "**Out of scope**"),
])
def test_every_record_has_one_ledger_row(cve: str, says: str) -> None:
    rows = [line for line in _section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("| not filed |") and says in rows[0]


def test_the_covered_rows_do_not_say_out_of_scope() -> None:
    for row in _section_rows():
        if not row.startswith(f"| {OPENAGENTS} "):
            assert "out of scope" not in row.lower()


def test_the_runtime_api_record_is_answered_in_prose_with_no_second_row() -> None:
    """CVE-2026-138077 has its row in the 2026-11-29 section; a row here would re-date it on
    the latency page, so today's section names it in prose only."""
    assert not [line for line in _section_rows() if line.startswith(f"| {AGENTDOCK_RUNTIME} ")]
    assert AGENTDOCK_RUNTIME in _section()
    text = LEDGER.read_text(encoding="utf-8")
    assert len([line for line in text.splitlines() if line.startswith(f"| {AGENTDOCK_RUNTIME} ")]) == 1


def test_the_section_sits_above_the_2026_11_29_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    assert text.index("\n## 2026-11-30 ") < text.index("\n## 2026-11-29 ")
