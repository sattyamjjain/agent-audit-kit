"""2026-12-04: agent and MCP records of 3 and 4 Dec, none filed by the watcher.

* CVE-2026-144453 (AgentCrew): the MCP client expands a tool schema's `$ref` with jsonref's
  default loader, so a server it lists makes it fetch URLs and open local files. PyPI
  `agentcrew-ai` from 0.6.11, where jsonref arrives, below 0.25.1, and the image
  `daltonnyx/agentcrew`: AAK-MCP-AGENTCREW-CVE-2026-144453-001.
* CVE-2026-142652 (Agenta): the span query's full-text filter wrote the search term into SQL.
  The API ships as `ghcr.io/agenta-ai/agenta-api`; PyPI's `agenta` is the SDK, with no API code.
  An image pin from v0.49.0 below v0.122.5: AAK-AGENTA-CVE-2026-142652-001.
* CVE-2026-77418 (Agent CI): the local GitHub API server ran the compare route's refs through
  a shell. npm `dtu-github-actions` and `@redwoodjs/agent-ci` from 0.8.0, whose code is
  0.8.1's, below 0.17.0: AAK-AGENTCI-CVE-2026-77418-001.
* CVE-2026-144226 (Kiro Crew): data home stores readable by every local user below 0.9.0. The
  image `ghcr.io/kirodotdev/kirocrew` is the one coordinate a project states:
  AAK-KIROCREW-CVE-2026-144226-001.
* CVE-2026-144586 (LangBot): MCP stdio workspace staging follows symlinks the Box sandbox
  plants. No fixed release; PyPI `langbot` from 4.10.0 through 4.11.9 and the image
  `rockchin/langbot`: AAK-MCP-LANGBOT-CVE-2026-144586-001, beside the presence-only
  CVE-2026-54449 rule, another flaw.
* CVE-2026-143808 (Agent Zero): the same fail-open as CVE-2026-138389, reached by never
  setting a login, on the same releases at the same band, so it joins
  AAK-AGENTZERO-CVE-2026-138389-001.
* CVE-2026-143869 and CVE-2026-143870 (OpenBMB Internet of Agents): out of scope. The records
  name a commit, the repository has no tag or release, and its one image carries only `latest`.

The NVD API records are saved unedited under tests/fixtures/nvd_cna, read on 2026-12-04, and
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."

AGENTCREW, AGENTA, AGENTCI, KIROCREW = "CVE-2026-144453", "CVE-2026-142652", "CVE-2026-77418", "CVE-2026-144226"
LANGBOT, AGENTZERO_NEW, AGENTZERO_OLD = "CVE-2026-144586", "CVE-2026-143808", "CVE-2026-138389"
IOA_AUTH, IOA_CRASH = "CVE-2026-143869", "CVE-2026-143870"
RECORDS = [AGENTCREW, AGENTA, AGENTCI, KIROCREW, LANGBOT, AGENTZERO_NEW, IOA_AUTH, IOA_CRASH]

AGENTCREW_PIN = "AAK-MCP-AGENTCREW-CVE-2026-144453-001"
AGENTA_PIN = "AAK-AGENTA-CVE-2026-142652-001"
AGENTCI_PIN = "AAK-AGENTCI-CVE-2026-77418-001"
KIROCREW_PIN = "AAK-KIROCREW-CVE-2026-144226-001"
LANGBOT_PIN = "AAK-MCP-LANGBOT-CVE-2026-144586-001"
LANGBOT_STDIO = "AAK-MCP-LANGBOT-CVE-2026-54449-001"
AGENTZERO_PIN = "AAK-AGENTZERO-CVE-2026-138389-001"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids, Adversa id)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str], str]] = {
    AGENTCREW_PIN: (AGENTCREW, Severity.MEDIUM, "cve-2026-144453-agentcrew", ["MCP03:2025", "MCP04:2025"],
                    ["ASI02", "ASI04"], "ADV-SSRF-02"),
    AGENTA_PIN: (AGENTA, Severity.HIGH, "cve-2026-142652-agenta", [], ["ASI03", "ASI04"], "ADV-SUPPLY-04"),
    AGENTCI_PIN: (AGENTCI, Severity.HIGH, "cve-2026-77418-agent-ci", [], ["ASI04", "ASI05"], "ADV-SUPPLY-04"),
    KIROCREW_PIN: (KIROCREW, Severity.MEDIUM, "cve-2026-144226-kirocrew", [], ["ASI03", "ASI04"], "ADV-SUPPLY-04"),
    LANGBOT_PIN: (LANGBOT, Severity.HIGH, "cve-2026-144586-langbot", ["MCP02:2025", "MCP04:2025"],
                  ["ASI04", "ASI05"], "ADV-INJECT-02"),
}
PIN_RULES = [AGENTCREW_PIN, AGENTCI_PIN, LANGBOT_PIN]     # a _Pin row; the caps end the limitation
IMAGE_ONLY = [AGENTA_PIN, KIROCREW_PIN]


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _affected(cve: str) -> dict[str, Any]:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    return data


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


def _package_json(root: Path, name: str, version: str, section: str = "dependencies") -> Path:
    return _write(root, "package.json", json.dumps({section: {name: version}}, indent=2))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}, indent=2))


def _compose(root: Path, image: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {image}\n")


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


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (AGENTCREW, "AgentCrew before 0.25.1 contains a server-side request forgery and local file read vulnerability"),
    (AGENTA, "Agenta is an open-source LLMOps platform. Prior to 0.122.5, the full-text content filter"),
    (AGENTCI, "Local CI is a ground-up rewrite of the GitHub Actions orchestration layer"),
    (KIROCREW, "Incorrect default permissions in the local data stores in Kiro Crew before 0.9.0"),
    (LANGBOT, "LangBot through 4.11.9 contains a symlink following vulnerability in MCP stdio workspace staging"),
    (AGENTZERO_NEW, "A weakness has been identified in agent0ai agent-zero up to 2.16."),
    (IOA_AUTH, "A weakness has been identified in OpenBMB Internet of Agents up to 9d78e88e47160eb42ee1ee8538c05e1c2c47877a."),
    (IOA_CRASH, "A security vulnerability has been detected in OpenBMB Internet of Agents up to 9d78e88e47160eb42ee1ee8538c05e1c2c47877a."),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "score", "severity"), [
    (AGENTCREW, 6.5, "MEDIUM"),
    (AGENTA, 7.7, "HIGH"),
    (AGENTCI, 8.8, "HIGH"),
    (KIROCREW, 5.5, "MEDIUM"),
    (LANGBOT, 8.2, "HIGH"),
    (AGENTZERO_NEW, 7.3, "HIGH"),
    (IOA_AUTH, 7.3, "HIGH"),
    (IOA_CRASH, 5.3, "MEDIUM"),
])
def test_scores_decide_each_band(cve: str, score: float, severity: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, severity)
    named = [rule for rule_id, rule in RULES.items() if cve in rule.cve_references and rule_id not in CLASS_RULES]
    assert [rule.severity.name for rule in named] in ([], [severity])


@pytest.mark.parametrize(("cve", "names"), [
    (AGENTCREW, {"packageURL": "pkg:pypi/agentcrew-ai", "versions": [
        {"version": "0", "lessThan": "0.25.1", "versionType": "semver", "status": "affected"}]}),
    (AGENTA, {"vendor": "Agenta-AI", "product": "agenta", "versions": [{"version": "< 0.122.5", "status": "affected"}]}),
    (AGENTCI, {"vendor": "redwoodjs", "product": "agent-ci",
               "versions": [{"version": ">= 0.8.1, < 0.17.0", "status": "affected"}]}),
    (KIROCREW, {"vendor": "Amazon", "product": "KiroCrew"}),
    (LANGBOT, {"packageURL": "pkg:pypi/langbot", "versions": [
        {"version": "0", "lessThanOrEqual": "4.11.9", "versionType": "semver", "status": "affected"}]}),
    (IOA_AUTH, {"product": "Internet of Agents",
                "versions": [{"version": "9d78e88e47160eb42ee1ee8538c05e1c2c47877a", "status": "affected"}]}),
    (IOA_CRASH, {"product": "Internet of Agents",
                 "versions": [{"version": "9d78e88e47160eb42ee1ee8538c05e1c2c47877a", "status": "affected"}]}),
])
def test_how_each_record_names_its_software(cve: str, names: dict[str, Any]) -> None:
    data = _affected(cve)
    assert {key: data[key] for key in names} == names


def test_the_agent_zero_record_lists_the_older_records_releases() -> None:
    """CVE-2026-143808 lists the two-part releases 2.0 to 2.16, as CVE-2026-138389 does."""
    listed = [(v["version"], v["status"]) for v in _affected(AGENTZERO_NEW)["versions"]]
    assert listed == [(f"2.{minor}", "affected") for minor in range(17)]
    assert listed == [(v["version"], v["status"]) for v in _affected(AGENTZERO_OLD)["versions"]]


@pytest.mark.parametrize(("cve", "mapped", "ranges"), [
    (AGENTCREW, ("PyPI", "agentcrew-ai", "packageURL"), [{"introduced": "0", "fixed": "0.25.1"}]),
    (LANGBOT, ("PyPI", "langbot", "packageURL"), [{"introduced": "0", "last_affected": "4.11.9"}]),
])
def test_what_aak_update_keeps_of_the_two_mapped_records(
        cve: str, mapped: tuple[str, str, str], ranges: list[dict[str, str]]) -> None:
    (entry,) = _entries(cve)
    assert (entry["ecosystem"], entry["name"], entry["mapped_by"]) == mapped
    assert entry["ranges"] == ranges and entry["versions"] == []


@pytest.mark.parametrize("cve", [AGENTA, AGENTCI, KIROCREW, AGENTZERO_NEW, IOA_AUTH, IOA_CRASH])
def test_the_other_records_map_to_no_package_and_no_launch_row(cve: str) -> None:
    """No packageURL, no collectionURL and no reviewed row: `aak update` carries none of them."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert nvd_feed.map_launch(_affected(cve), nvd_feed.load_launch_map()) is None
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


def test_none_is_in_the_bundled_feed() -> None:
    text = advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8")
    assert [cve for cve in RECORDS if cve in text] == []


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.category is Category.SUPPLY_CHAIN
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references
    assert "2026-12-0" in rule.limitations


@pytest.mark.parametrize("rule_id", PIN_RULES)
def test_pin_limitations_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


@pytest.mark.parametrize("rule_id", IMAGE_ONLY)
def test_image_limitations_end_like_their_neighbours(rule_id: str) -> None:
    assert RULES[rule_id].limitations.endswith(IMAGE_ENDING)
    assert RULES[rule_id].limitations.startswith("Reads image references only")


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, severity, fixture, *_ = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is severity
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg))
    assert rows == {
        AGENTCREW_PIN: [(("agentcrew-ai",), (0, 25, 1), (0, 6, 11), (), True, "py", None)],
        AGENTCI_PIN: [(("dtu-github-actions", "@redwoodjs/agent-ci"), (0, 17, 0), (0, 8, 0), (), True, "js", None)],
        LANGBOT_PIN: [(("langbot",), (4, 11, 10), (4, 10, 0), (), False, "py", None)],
    }


def test_image_rows() -> None:
    rows = {p.rule_id: (p.image, p.floor, p.introduced, p.floating_affected, p.cves, p.suffix)
            for p in container_image_pins._PINS if p.rule_id in NEW or p.rule_id == AGENTZERO_PIN}
    assert rows == {
        AGENTCREW_PIN: ("daltonnyx/agentcrew", (0, 25, 1), (0, 6, 11), False, (AGENTCREW,), None),
        AGENTA_PIN: ("ghcr.io/agenta-ai/agenta-api", (0, 122, 5), (0, 49, 0), False, (AGENTA,), None),
        KIROCREW_PIN: ("ghcr.io/kirodotdev/kirocrew", (0, 9, 0), None, False, (KIROCREW,), None),
        LANGBOT_PIN: ("rockchin/langbot", (4, 11, 10), (4, 10, 0), True, (LANGBOT,), None),
        AGENTZERO_PIN: ("agent0ai/agent-zero", (2, 17, 0), None, True, (AGENTZERO_OLD, AGENTZERO_NEW), None),
    }


# A rule for the code shape, which names the record beside its version pin; its severity is the
# shape's, not the record's band.
CLASS_RULES = frozenset({"AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"})


def test_the_code_shape_rule_names_the_agentcrew_record() -> None:
    assert AGENTCREW in RULES["AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"].cve_references


def test_each_record_is_named_by_one_rule_or_none() -> None:
    named: dict[str, list[str]] = {}
    for rule_id, rule in RULES.items():
        for cve in rule.cve_references:
            if cve in RECORDS and rule_id not in CLASS_RULES:
                named.setdefault(cve, []).append(rule_id)
    assert named == {AGENTCREW: [AGENTCREW_PIN], AGENTA: [AGENTA_PIN], AGENTCI: [AGENTCI_PIN],
                     KIROCREW: [KIROCREW_PIN], LANGBOT: [LANGBOT_PIN], AGENTZERO_NEW: [AGENTZERO_PIN]}


def test_the_older_rows_stand() -> None:
    (stdio,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == LANGBOT_STDIO]
    assert (stdio.names, stdio.floor, stdio.introduced, stdio.ecosystem) == (("langbot",), None, None, None)
    assert RULES[LANGBOT_STDIO].cve_references == ["CVE-2026-54449"]


# ---- AgentCrew, CVE-2026-144453 -------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("agentcrew-ai==0.6.10", False),        # no jsonref
    ("agentcrew-ai==0.6.11", True),         # jsonref arrives, for the GitHub Copilot provider
    ("agentcrew-ai==0.6.11.post1", True),
    ("agentcrew-ai==0.6.11.post2", True),   # every provider
    ("agentcrew-ai==0.6.12", True),
    ("agentcrew-ai==0.25.0", True),
    ("agentcrew-ai==0.25.1", False),        # the fix, `latest` on 2026-12-04
    ("agentcrew-ai", False),                # a stated version is required
    ("agentcrew-ai>=0.24,<0.26", True),
    ("agentcrew-ai>=0.25.1", False),
    ("agentcrew_ai==0.25.0", True),         # PEP 503 name
    ("agentcrew==0.1.0", False),            # agentcrew.org's package, another project
])
def test_agentcrew_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (AGENTCREW_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_agentcrew_uvx_lockfile_subdirectory_and_npm_twin(tmp_path: Path) -> None:
    assert AGENTCREW_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "--from", "agentcrew-ai==0.25.0", "agentcrew"))
    assert AGENTCREW_PIN in _pin_ids(_uv_lock(tmp_path / "b", "agentcrew-ai", "0.20.0"))
    assert AGENTCREW_PIN not in _pin_ids(_package_json(tmp_path / "c", "agentcrew-ai", "0.25.0"))
    nested = _write(tmp_path / "d", "services/agent/pyproject.toml",
                    '[project]\nname = "agent"\nversion = "0.1.0"\ndependencies = ["agentcrew-ai==0.25.0"]\n')
    assert AGENTCREW_PIN not in _pin_ids(nested)


@pytest.mark.parametrize(("image", "fires"), [
    ("daltonnyx/agentcrew:v0.6.9", False),
    ("daltonnyx/agentcrew:v0.6.11", True),
    ("daltonnyx/agentcrew:0.6.11", True),
    ("daltonnyx/agentcrew:v0.25.0", True),
    ("daltonnyx/agentcrew:v0.25.0-42fe4cc-147", True),   # the build tag beside each release
    ("daltonnyx/agentcrew:0.25.1", False),
    ("daltonnyx/agentcrew:latest", False),               # the 0.25.1 digest on 2026-12-03
    ("daltonnyx/agentcrew", False),
    ("daltonnyx/agentcrew:beta", False),
    ("docker.io/daltonnyx/agentcrew:0.25.0", False),
])
def test_agentcrew_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (AGENTCREW_PIN in _image_ids(_compose(tmp_path, image))) is fires


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("0.6.10", False, True),    # the record's range starts at 0: the feed reports it alone
    ("0.25.0", True, False),    # the MEDIUM pin stands the MEDIUM feed finding down
    ("0.25.1", False, False),
])
def test_agentcrew_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    _cache(AGENTCREW)
    findings = run_scan(_uv_lock(tmp_path, "agentcrew-ai", version)).findings
    assert (AGENTCREW_PIN in {f.rule_id for f in findings}) is pinned
    assert (AGENTCREW in _feed(findings)) is fed
    if fed:
        assert _feed(findings)[AGENTCREW] is Severity.MEDIUM


def test_agentcrew_feed_entry_is_live_under_the_pin(tmp_path: Path) -> None:
    _cache(AGENTCREW)
    root = _uv_lock(tmp_path, "agentcrew-ai", "0.25.0")
    (line,) = {f.line_number for f in run_scan(root).findings if f.rule_id == AGENTCREW_PIN}
    kept = run_scan(root, rules=[KNOWN]).findings
    assert [(f.line_number, f.severity) for f in kept if AGENTCREW in f.evidence] == [(line, Severity.MEDIUM)]


# ---- Agenta, CVE-2026-142652 ----------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("ghcr.io/agenta-ai/agenta-api:v0.48.8", False),     # no full-text filter
    ("ghcr.io/agenta-ai/agenta-api:v0.49.0", True),      # `_handle_fts_field` arrives
    ("ghcr.io/agenta-ai/agenta-api:0.62.1", True),       # a release tag pushed without the `v`
    ("ghcr.io/agenta-ai/agenta-api:v0.122.4", True),
    ("ghcr.io/agenta-ai/agenta-api:v0.122.5", False),    # the fix
    ("ghcr.io/agenta-ai/agenta-api:v0.133.0", False),
    ("ghcr.io/agenta-ai/agenta-api:latest", False),      # the v0.133.0 digest on 2026-12-04
    ("ghcr.io/agenta-ai/agenta-api", False),
    ("ghcr.io/agenta-ai/agenta-api:${AGENTA_API_IMAGE_TAG:-latest}", False),   # the vendor's compose
    ("ghcr.io/agenta-ai/agenta-api:pr-3787-03d7449", False),
    ("ghcr.io/agenta-ai/internal-ee-agenta-api:v0.122.4", False),
    ("ghcr.io/agenta-ai/agenta-web:v0.122.4", False),
])
def test_agenta_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (AGENTA_PIN in _image_ids(_compose(tmp_path, image))) is fires


def test_agenta_dockerfile_and_helm_values(tmp_path: Path) -> None:
    assert AGENTA_PIN in _image_ids(_write(tmp_path / "a", "Dockerfile", "FROM ghcr.io/agenta-ai/agenta-api:v0.100.0\n"))
    values = "api:\n  image:\n    repository: ghcr.io/agenta-ai/agenta-api\n    tag: v0.110.0\n"
    assert AGENTA_PIN in _image_ids(_write(tmp_path / "b", "values.yaml", values))


def test_agenta_sdk_is_not_judged(tmp_path: Path) -> None:
    findings = run_scan(_requirements(tmp_path, "agenta==0.122.4")).findings
    assert not [f for f in findings if f.rule_id == AGENTA_PIN or AGENTA in f.evidence]


# ---- Agent CI, CVE-2026-77418 ---------------------------------------------------------------


@pytest.mark.parametrize("name", ["dtu-github-actions", "@redwoodjs/agent-ci"])
@pytest.mark.parametrize(("version", "fires"), [
    ("0.7.1", False),      # no compare route
    ("0.8.0", True),       # the route arrives; dist/ is 0.8.1's
    ("0.8.1", True),       # where the advisory starts
    ("0.16.2", True),
    ("0.17.0", False),     # execFileSync with checked refs
    ("0.18.1", False),     # `latest` on 2026-12-04
    ("^0.16.0", True),
    ("~0.17.0", False),
    ("latest", False),     # a stated version is required
])
def test_agent_ci_package_json(tmp_path: Path, name: str, version: str, fires: bool) -> None:
    assert (AGENTCI_PIN in _pin_ids(_package_json(tmp_path, name, version, "devDependencies"))) is fires


def test_agent_ci_npx_lockfile_and_other_names(tmp_path: Path) -> None:
    assert AGENTCI_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@redwoodjs/agent-ci@0.16.2", "run"))
    assert AGENTCI_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@redwoodjs/agent-ci", "run"))
    assert AGENTCI_PIN in _pin_ids(_npm_lock(tmp_path / "c", "dtu-github-actions", "0.12.4"))
    assert AGENTCI_PIN not in _pin_ids(_package_json(tmp_path / "d", "run-local-ci", "0.18.1"))
    assert AGENTCI_PIN not in _pin_ids(_requirements(tmp_path / "e", "dtu-github-actions==0.16.2"))
    nested = _package_json(tmp_path / "f" / "packages" / "app", "@redwoodjs/agent-ci", "0.16.2")
    assert AGENTCI_PIN not in _pin_ids(tmp_path / "f")
    assert AGENTCI_PIN in _pin_ids(nested)


# ---- Kiro Crew, CVE-2026-144226 -------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("ghcr.io/kirodotdev/kirocrew:0.1.0-nightly.20260727182119", True),   # the oldest tag on GHCR
    ("ghcr.io/kirodotdev/kirocrew:0.1.1", True),           # the first release
    ("ghcr.io/kirodotdev/kirocrew:0.8.0", True),
    ("ghcr.io/kirodotdev/kirocrew:0.8.0-insider.16", True),
    ("ghcr.io/kirodotdev/kirocrew:0.9.0-insider.3", False),  # read as 0.9.0
    ("ghcr.io/kirodotdev/kirocrew:0.9.0", False),          # the fix
    ("ghcr.io/kirodotdev/kirocrew:0.14.1", False),
    ("ghcr.io/kirodotdev/kirocrew:stable", False),         # the 0.14.1 digest on 2026-12-04
    ("ghcr.io/kirodotdev/kirocrew:latest", False),
    ("ghcr.io/kirodotdev/kirocrew:insider", False),
    ("ghcr.io/kirodotdev/kirocrew", False),
    ("kirodotdev/kirocrew:0.8.0", False),                  # not the GHCR name
])
def test_kirocrew_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (KIROCREW_PIN in _image_ids(_compose(tmp_path, image))) is fires


def test_kirocrew_docker_run_and_the_pypi_placeholder(tmp_path: Path) -> None:
    assert KIROCREW_PIN in _image_ids(_mcp(tmp_path / "a", "docker", "run", "-d", "-p", "127.0.0.1:5476:5476",
                                           "ghcr.io/kirodotdev/kirocrew:0.7.2"))
    findings = run_scan(_requirements(tmp_path / "b", "kirocrew==1.0.1")).findings
    assert not [f for f in findings if f.rule_id == KIROCREW_PIN or KIROCREW in f.evidence]


# ---- LangBot, CVE-2026-144586 ---------------------------------------------------------------


@pytest.mark.parametrize(("line", "new", "stdio"), [
    ("langbot==4.9.7", False, True),      # no `loaders/mcp_stdio.py`
    ("langbot==4.10.0b1", True, True),    # the staging arrives
    ("langbot==4.10.0", True, True),
    ("langbot==4.11.0", True, True),
    ("langbot==4.11.9", True, True),      # the newest release, `latest` on 2026-12-04
    ("langbot==4.11.10", False, True),    # the next patch: not reported, not claimed fixed
    ("langbot", True, True),              # `latest` is affected, so no version is needed
    ("langbot>=4.11", True, True),
])
def test_langbot_requirements(tmp_path: Path, line: str, new: bool, stdio: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (LANGBOT_PIN in found, LANGBOT_STDIO in found) == (new, stdio)


def test_langbot_lockfile_and_npm_placeholder(tmp_path: Path) -> None:
    assert LANGBOT_PIN in _pin_ids(_uv_lock(tmp_path / "a", "langbot", "4.10.11"))
    assert LANGBOT_PIN not in _pin_ids(_package_json(tmp_path / "b", "langbot", "0.0.1"))
    assert LANGBOT_PIN in _pin_ids(_mcp(tmp_path / "c", "uvx", "langbot==4.11.9"))
    assert LANGBOT_PIN not in _pin_ids(_mcp(tmp_path / "d", "uvx", "langbot==4.9.7"))


@pytest.mark.parametrize(("image", "fires"), [
    ("rockchin/langbot:v4.9.7", False),
    ("rockchin/langbot:v4.10.0", True),
    ("rockchin/langbot:v4.11.9", True),
    ("rockchin/langbot:v4.11.9-valkey", True),
    ("rockchin/langbot:v4.11.9-milvus", True),
    ("rockchin/langbot:latest", True),          # the v4.11.9 digest on 2026-12-04, the compose file's tag
    ("rockchin/langbot", True),
    ("rockchin/langbot:latest-valkey", False),  # states no version
    ("rockchin/langbot:master", False),
    ("rockchin/langbot:sha-aa3d9a5f1758bd8fd0962ab591f899b6997a37d1", False),
    ("rockchin/langbot:v4.11.10", False),
    ("docker.io/rockchin/langbot:v4.11.9", False),
])
def test_langbot_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (LANGBOT_PIN in _image_ids(_compose(tmp_path, image))) is fires


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("4.9.7", False, True),     # the record's range starts at 0: the feed reports it alone
    ("4.11.9", True, False),    # the HIGH pin stands the HIGH feed finding down
    ("4.11.10", False, False),  # past the record's last affected release
])
def test_langbot_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    _cache(LANGBOT)
    findings = run_scan(_uv_lock(tmp_path, "langbot", version)).findings
    assert (LANGBOT_PIN in {f.rule_id for f in findings}) is pinned
    assert (LANGBOT in _feed(findings)) is fed
    if fed:
        assert _feed(findings)[LANGBOT] is Severity.HIGH
    assert LANGBOT_STDIO in {f.rule_id for f in findings}


# ---- Agent Zero, CVE-2026-143808 joins CVE-2026-138389 --------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("agent0ai/agent-zero:v2.0", True),      # the record's first listed release
    ("agent0ai/agent-zero:v2.8", True),
    ("agent0ai/agent-zero:v2.16", True),     # its last, the newest release
    ("agent0ai/agent-zero:latest", True),    # the v2.16 digest on 2026-12-04
    ("agent0ai/agent-zero:v2.17", False),
])
def test_agent_zero_reports_the_records_releases(tmp_path: Path, image: str, fires: bool) -> None:
    findings = container_image_pins.scan(_compose(tmp_path, image))[0]
    hits = [f for f in findings if f.rule_id == AGENTZERO_PIN]
    assert bool(hits) is fires
    if fires:
        assert AGENTZERO_NEW in hits[0].evidence and AGENTZERO_OLD in hits[0].evidence


def test_agent_zero_fixture_pair_for_the_new_record() -> None:
    fixture = CVES / "cve-2026-143808-agent-zero"
    vulnerable = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == AGENTZERO_PIN]
    assert len(vulnerable) == 1 and vulnerable[0].severity is Severity.HIGH
    assert AGENTZERO_PIN not in {f.rule_id for f in run_scan(fixture / "negative").findings}


def test_agent_zero_rule_text_names_both_records() -> None:
    rule = RULES[AGENTZERO_PIN]
    assert rule.cve_references == [AGENTZERO_OLD, AGENTZERO_NEW]
    assert rule.severity is Severity.HIGH
    assert "never set or lost" in rule.title
    assert "does not cover a deployment that never set a login" in rule.description
    assert "AUTH_PASSWORD` in `usr/.env` before the first start" in rule.remediation
    assert "No release was fixed on 2026-12-04" in rule.limitations


def test_agent_zero_records_build_no_launch_entry() -> None:
    assert nvd_feed.cna_ranges(_affected(AGENTZERO_NEW), advisory_feed.LAUNCH) == ([], [])


# ---- OpenBMB Internet of Agents, CVE-2026-143869 and CVE-2026-143870: out of scope ----------


def test_internet_of_agents_names_nothing_a_project_states(tmp_path: Path) -> None:
    """The records name a commit; IoA's one image carries only `latest`, which its compose
    files retag as a local `ioa-server`, and PyPI's `ioa` is another project."""
    _write(tmp_path, "docker-compose.yml", "services:\n  server:\n    image: ioa-server:latest\n"
                                           "  hub:\n    image: weize/ioa-server:latest\n")
    _write(tmp_path, "requirements.txt", "ioa==0.1.0\n")
    findings = run_scan(tmp_path).findings
    assert not [f for f in findings if {IOA_AUTH, IOA_CRASH} & set(re.findall(r"CVE-\d{4}-\d+", f.evidence))]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_agents_1204", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("cve", [AGENTCREW, LANGBOT])
def test_the_new_rows_report_every_release_at_or_above_their_floors(cve: str) -> None:
    w = _watcher()
    rows = w.pin_rows()
    (entry,) = _entries(cve)
    assert w.stale_pin(entry, [r for r in rows if r.names_package(entry["ecosystem"], entry["name"])]) is None


def test_the_ledger_names_every_record(monkeypatch: pytest.MonkeyPatch) -> None:
    w = _watcher()
    monkeypatch.setattr(w, "CHANGELOG_PATH", LEDGER)
    assert set(RECORDS) <= w._already_tracked()


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
SECTION = re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): agent and MCP records of 3 and 4 Dec, ")
LEDGER_SAYS = {
    AGENTCREW: f"**New pin** `{AGENTCREW_PIN}`",
    AGENTA: f"**New image pin** `{AGENTA_PIN}`",
    AGENTCI: f"**New pin** `{AGENTCI_PIN}`",
    KIROCREW: f"**New image pin** `{KIROCREW_PIN}`",
    LANGBOT: f"**New pin** `{LANGBOT_PIN}`",
    AGENTZERO_NEW: f"**Joins** `{AGENTZERO_PIN}`",
    IOA_AUTH: "**Out of scope**",
    IOA_CRASH: "**Out of scope**",
}


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = SECTION.search(text)
    assert match, "the 2026-12-04 agents section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "says"), sorted(LEDGER_SAYS.items()))
def test_every_record_has_one_ledger_row(cve: str, says: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("| not filed |") and says in rows[0]
    if "Out of scope" not in says:
        assert "out of scope" not in rows[0].lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(RECORDS)


@pytest.mark.parametrize("cve", RECORDS)
def test_every_record_has_its_heading(cve: str) -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and "(not filed)" in h]


def test_the_title_counts_the_new_rules() -> None:
    assert ", 5 new rules," in _ledger_section().splitlines()[1]


# The two 2026-12-04 sections released in 0.6.37, under any label.
OLDER_SECTIONS = (
    re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): #1283 to #1292, "),
    re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): #1287, #1295 to #1299, "),
)


def test_the_section_sits_above_the_released_2026_12_04_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = SECTION.search(text)
    assert match
    for older in OLDER_SECTIONS:
        found = older.search(text)
        assert found and match.start() < found.start()
