"""2026-12-04 dispositions: #1283, #1284, #1285, #1289, #1291 and #1292.

Three new rules. Two image pins for the AutoGPT Platform's `significantgravitas/autogpt`, one per
record: MCPToolBlock's credential lookup (CVE-2026-133462, #1283) and the redirect check that a
backslash fooled (CVE-2026-133449, #1289), both on the advisories' image range, 0.7.1 below
0.11.1. One PyPI pin for LiteLLM's stdio MCP servers (CVE-2026-136535, #1285), ZDI's 0-day with no
fixed release, from 1.74.3, where the stdio transport arrives, below 1.104.0, where the vendor's
mitigation starts. Electerm's MCP Server widget (CVE-2026-136630, #1284) gets no pin: npm's
`electerm` is an installer that downloads the current release whatever its own version, and the
record's packageURL leaves it to AAK-KNOWN-VULN-001 after `aak update`, measured here. The two
WordPress plugins, AI Engine (CVE-2026-131589, #1291) and Secure MCP Server (CVE-2026-131688,
#1292), are out of scope. Ranges were read at the platform's git tags, in Docker Hub's tags, in
the wheels and in the npm tarballs; NVD's records are saved unedited under tests/fixtures/nvd_cna,
and `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import re
import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07, supply_chain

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


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


AUTOGPT_MCP, AUTOGPT_REDIRECT, LITELLM, ELECTERM = (
    "CVE-2026-133462", "CVE-2026-133449", "CVE-2026-136535", "CVE-2026-136630")
AI_ENGINE, SECURE_MCP = "CVE-2026-131589", "CVE-2026-131688"

AUTOGPT_MCP_PIN = "AAK-MCP-AUTOGPT-CVE-2026-133462-001"
AUTOGPT_REDIRECT_PIN = "AAK-AUTOGPT-CVE-2026-133449-001"
AUTOGPT_OLD = "AAK-AUTOGPT-CVE-2026-130178-001"
LITELLM_PIN = "AAK-MCP-LITELLM-CVE-2026-136535-001"
LITELLM_OLD = ("AAK-MCP-LITELLM-CVE-2026-59822-001", "AAK-MCP-LITELLM-CVE-2026-114612-001",
               "AAK-MCP-LITELLM-CVE-2026-40217-001")
_LITELLM_HERE = {LITELLM_PIN, *LITELLM_OLD}
AUTOGPT_PINS = (AUTOGPT_MCP_PIN, AUTOGPT_REDIRECT_PIN)
AUTOGPT_IMAGE = "significantgravitas/autogpt"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    AUTOGPT_MCP_PIN: (AUTOGPT_MCP, Severity.HIGH, "cve-2026-133462-autogpt",
                      ["MCP02:2025", "MCP07:2025", "MCP04:2025"], ["ASI02", "ASI03", "ASI04"]),
    AUTOGPT_REDIRECT_PIN: (AUTOGPT_REDIRECT, Severity.MEDIUM, "cve-2026-133449-autogpt", [], ["ASI03", "ASI04"]),
    LITELLM_PIN: (LITELLM, Severity.HIGH, "cve-2026-136535-litellm", ["MCP05:2025", "MCP04:2025"],
                  ["ASI04", "ASI05"]),
}

# issue -> (CVE, the rule its ledger row names, or None for a row with no rule)
ISSUES: dict[str, tuple[str, str | None]] = {
    "#1283": (AUTOGPT_MCP, AUTOGPT_MCP_PIN),
    "#1284": (ELECTERM, None),
    "#1285": (LITELLM, LITELLM_PIN),
    "#1289": (AUTOGPT_REDIRECT, AUTOGPT_REDIRECT_PIN),
    "#1291": (AI_ENGINE, None),
    "#1292": (SECURE_MCP, None),
}
OUT_OF_SCOPE = (AI_ENGINE, SECURE_MCP)


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (AUTOGPT_MCP, "AutoGPT is a workflow automation platform for creating, deploying, and managing continuous "
                  "artificial intelligence agents. From 0.6.49 before 0.11.0, the MCPToolBlock auto-lookup"),
    (AUTOGPT_REDIRECT, "AutoGPT is a workflow automation platform for creating, deploying, and managing "
                       "continuous artificial intelligence agents. In versions 0.6.1 through 0.10.0, credentials"),
    (LITELLM, "LiteLLM MCP Command Injection Remote Code Execution Vulnerability."),
    (ELECTERM, "Electerm before 5.9.0 contains an origin validation vulnerability in the MCP Server widget"),
    (AI_ENGINE, "The AI Engine \u2013 MCP Server & AI Chatbot for WordPress, with Claude, ChatGPT & Gemini plugin "
                "for WordPress is vulnerable to Limited Arbitrary File Upload in all versions up to, and "
                "including, 3.9.4"),
    (SECURE_MCP, "The Secure MCP Server for Claude, ChatGPT, Gemini, Cursor and other AI Agents plugin for "
                 "WordPress is vulnerable to authorization bypass in all versions up to, and including, 1.5.8"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (AUTOGPT_MCP, "cvssMetricV31", 8.7, "HIGH"),
    (AUTOGPT_REDIRECT, "cvssMetricV31", 5.3, "MEDIUM"),
    (LITELLM, "cvssMetricV30", 7.2, "HIGH"),       # ZDI's CVSS 3.0, the record's only score
    (ELECTERM, "cvssMetricV31", 7.5, "HIGH"),
    (AI_ENGINE, "cvssMetricV31", 7.2, "HIGH"),
    (SECURE_MCP, "cvssMetricV31", 8.1, "HIGH"),
])
def test_scores(cve: str, metric: str, score: float, severity: str) -> None:
    data = _nvd(cve)["cve"]["metrics"][metric][0]["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (score, severity)
    for rule_id in (r for r, spec in NEW.items() if spec[0] == cve):
        assert RULES[rule_id].severity.name == severity


def test_litellm_has_no_cvss_31_score() -> None:
    assert set(_nvd(LITELLM)["cve"]["metrics"]) == {"cvssMetricV30", "ssvcV203"}


@pytest.mark.parametrize(("cve", "platform_range"), [
    (AUTOGPT_MCP, ">= 0.6.49, < 0.11.0"),
    (AUTOGPT_REDIRECT, ">= 0.6.1, < 0.11.0"),
])
def test_autogpt_records_give_the_platform_and_the_image_ranges(cve: str, platform_range: str) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    named = {(d["product"], d["versions"][0]["version"]) for d in block["affectedData"]}
    assert named == {("AutoGPT", ">= 0.7.1, < 0.11.1"), ("autogpt-platform-beta", platform_range)}
    assert all("packageURL" not in d for d in block["affectedData"])


def test_litellm_record_names_one_release_and_zdi() -> None:
    record = _nvd(LITELLM)["cve"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"], data["defaultStatus"]) == ("LiteLLM", "LiteLLM", "unknown")
    assert data["versions"] == [{"version": "1.88.0", "status": "affected"}]
    assert [r["url"] for r in record["references"]] == ["https://www.zerodayinitiative.com/advisories/ZDI-26-1031/"]


def test_electerm_record_names_npm_by_package_url() -> None:
    (block,) = _nvd(ELECTERM)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert (data["packageURL"], data["collectionURL"]) == ("pkg:npm/electerm", "https://registry.npmjs.org")
    assert data["versions"] == [{"version": "0", "lessThan": "5.9.0", "versionType": "semver", "status": "affected"}]


@pytest.mark.parametrize(("cve", "vendor", "last"), [
    (AI_ENGINE, "tigroumeow", "3.9.4"),
    (SECURE_MCP, "cyberlord92", "1.5.8"),
])
def test_wordpress_records_name_a_plugin_and_no_package(cve: str, vendor: str, last: str) -> None:
    record = _nvd(cve)["cve"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert data["vendor"] == vendor and "packageURL" not in data and "collectionURL" not in data
    assert data["versions"] == [{"version": "0", "lessThanOrEqual": last, "versionType": "semver",
                                 "status": "affected"}]
    assert all(r["url"].startswith(("https://plugins.trac.wordpress.org/", "https://www.wordfence.com/"))
               for r in record["references"])


@pytest.mark.parametrize("cve", [AUTOGPT_MCP, AUTOGPT_REDIRECT, LITELLM, AI_ENGINE, SECURE_MCP])
def test_records_that_map_to_no_package(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert _entries(cve) == []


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
    assert "2026-12-04" in rule.limitations
    assert len(rule.adversa_references) == 1


@pytest.mark.parametrize("rule_id", AUTOGPT_PINS)
def test_autogpt_rules_are_image_rules(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.startswith("Reads image references only")
    assert "AAK-KNOWN-VULN-001 does not report it" in limitations
    assert limitations.endswith("commented-out lines are skipped.")


def test_litellm_rule_ends_with_the_manifest_caps() -> None:
    limitations = RULES[LITELLM_PIN].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations
    assert "LITELLM_ENABLE_MCP_STDIO=true" in limitations and "not the environment" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, _severity, fixture, _mcp, _agentic = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows = [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW]
    assert rows == [(("litellm",), (1, 104, 0), (1, 74, 3), (), True, "py", None)]


def test_image_rows() -> None:
    rows = {p.rule_id: (p.image, p.introduced, p.floor, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id in NEW}
    assert rows == {
        AUTOGPT_MCP_PIN: (AUTOGPT_IMAGE, (0, 7, 1), (0, 11, 1), (AUTOGPT_MCP,), False, None),
        AUTOGPT_REDIRECT_PIN: (AUTOGPT_IMAGE, (0, 7, 1), (0, 11, 1), (AUTOGPT_REDIRECT,), False, None),
    }


def test_the_older_rows_stand() -> None:
    (old,) = [p for p in container_image_pins._PINS if p.rule_id == AUTOGPT_OLD]
    assert (old.introduced, old.floor) == ((0, 7, 1), (0, 9, 0))
    # Only this batch's rows and the three before it: later batches add litellm rows of their own
    # (CVE-2026-147683 on 2026-12-10), each pinned by its own test file.
    litellm = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS
               if p.names == ("litellm",) and p.rule_id in _LITELLM_HERE}
    assert litellm == {
        LITELLM_OLD[0]: ((1, 84, 0), None),
        LITELLM_OLD[1]: ((1, 100, 4), (1, 87, 0)),
        LITELLM_OLD[2]: ((1, 83, 10), (1, 81, 8)),
        LITELLM_PIN: ((1, 104, 0), (1, 74, 3)),
    }
    assert supply_chain._LITELLM_PATCHED == (1, 83, 7)


# ---- AutoGPT Platform, CVE-2026-133462 and CVE-2026-133449 ----------------------------------


@pytest.mark.parametrize(("tag", "fires", "old"), [
    ("v0.7.1", True, True),       # the oldest release tag on Docker Hub
    ("v0.8.4", True, True),
    ("v0.9.0", True, False),      # the older rule's fix
    ("v0.10.0", True, False),     # the last image below the fix; lookup and urlparse both present
    ("v0.11.0", True, False),     # no such image; inside the advisories' image range
    ("v0.11.1", False, False),    # the first image with platform v0.11.0's fixes
    ("v0.12.2", False, False),
    ("latest", False, False),     # the v0.12.2 digest on 2026-12-04
    ("sha-e2316d032883070a2e9aded36d2eb38b8e3a03df", False, False),   # v0.10.0's commit, states no version
    ("canary-sha-56b2927f0faec04af4e735d7406dffe4559c3ebc", False, False),
])
def test_autogpt_images(tmp_path: Path, tag: str, fires: bool, old: bool) -> None:
    found = _image_ids(_compose(tmp_path, f"{AUTOGPT_IMAGE}:{tag}"))
    assert {rule_id: rule_id in found for rule_id in AUTOGPT_PINS} == dict.fromkeys(AUTOGPT_PINS, fires)
    assert (AUTOGPT_OLD in found) is old


@pytest.mark.parametrize("image", [
    AUTOGPT_IMAGE,                                    # untagged: `latest`
    f"docker.io/{AUTOGPT_IMAGE}:v0.10.0",             # matched by the bare name the docs use
    "significantgravitas/auto-gpt:v0.10.0",           # AutoGPT Classic
])
def test_autogpt_references_not_read(tmp_path: Path, image: str) -> None:
    assert not set(AUTOGPT_PINS) & set(_image_ids(_compose(tmp_path, image)))


def test_autogpt_docker_run_and_dockerfile(tmp_path: Path) -> None:
    root = _mcp(tmp_path / "a", "docker", "run", "-i", "--rm", f"{AUTOGPT_IMAGE}:v0.10.0")
    assert set(AUTOGPT_PINS) <= set(_image_ids(root))
    root = _write(tmp_path / "b", "Dockerfile", f"FROM {AUTOGPT_IMAGE}:v0.10.0\n")
    assert set(AUTOGPT_PINS) <= set(_image_ids(root))


@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "agpt==0.2.2\n"),             # AutoGPT Classic
    ("requirements.txt", "autogpt==0.0.1\n"),          # another project
    ("package.json", json.dumps({"dependencies": {"autogpt": "0.0.1"}})),
])
def test_autogpt_has_no_package_row(tmp_path: Path, name: str, text: str) -> None:
    root = _write(tmp_path, name, text)
    assert not set(AUTOGPT_PINS) & (set(_pin_ids(root)) | set(_image_ids(root)))
    assert not [p for p in mcp_cve_pins_2026_07._PINS if "autogpt" in " ".join(p.names) or "agpt" in p.names]


# ---- LiteLLM, CVE-2026-136535 ---------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("litellm==1.74.2", False),       # no stdio transport
    ("litellm==1.74.3", True),        # the stdio transport arrives
    ("litellm==1.74.3rc1", True),     # a pre-release reads as its release
    ("litellm==1.83.6", True),        # the allowlist, which takes any arguments
    ("litellm==1.88.0", True),        # the release ZDI's record names
    ("litellm==1.103.2", True),       # no gate
    ("litellm==1.103.11", True),      # cut after 1.104.0, sorts below it, no gate
    ("litellm==1.104.0", False),      # stdio off unless LITELLM_ENABLE_MCP_STDIO=true
    ("litellm==1.108.24", False),
    ("litellm==1.112.1", False),      # `latest` on 2026-12-04, keeps the gate
    ("litellm", False),               # a stated version is required
    ("litellm>=1.100", True),
    ("litellm>=1.104.0", False),
    ("litellm[proxy]==1.88.0", True),
])
def test_litellm_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (LITELLM_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def _litellm_here(root: Path) -> set[str]:
    return set(_pin_ids(root)) & _LITELLM_HERE


def test_litellm_beside_the_older_rows(tmp_path: Path) -> None:
    assert _litellm_here(_requirements(tmp_path / "a", "litellm==1.88.0")) == {LITELLM_PIN, LITELLM_OLD[1]}
    assert _litellm_here(_requirements(tmp_path / "b", "litellm==1.103.11")) == {LITELLM_PIN}
    assert _litellm_here(_requirements(tmp_path / "c", "litellm")) == {LITELLM_OLD[0]}


def test_litellm_uvx_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert LITELLM_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "litellm@1.88.0"))
    assert LITELLM_PIN not in _pin_ids(_mcp(tmp_path / "b", "uvx", "litellm@1.104.0"))
    assert LITELLM_PIN in _pin_ids(_uv_lock(tmp_path / "c", "litellm", "1.103.11"))
    assert LITELLM_PIN not in _pin_ids(_package_json(tmp_path / "d", "litellm", "1.88.0"))   # npm's JS port


def test_litellm_image_is_not_read(tmp_path: Path) -> None:
    root = _compose(tmp_path, "ghcr.io/berriai/litellm:main-v1.88.0-stable")
    assert LITELLM_PIN not in _pin_ids(root) and LITELLM_PIN not in _image_ids(root)


# ---- Electerm, CVE-2026-136630: the advisory feed, no pin -----------------------------------


def test_electerm_record_maps_to_npm_by_package_url() -> None:
    assert nvd_feed.record_packages(_nvd(ELECTERM), nvd_feed.load_package_map()) == [
        ("npm", "electerm", "packageURL")]
    (entry,) = _entries(ELECTERM)
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "npm", "electerm", [{"introduced": "0", "fixed": "5.9.0"}])


@pytest.mark.parametrize(("version", "fed"), [
    ("5.0.6", True),
    ("5.8.0", True),      # the last npm release below the fix; npm has no 5.8.1
    ("5.9.0", False),
    ("6.0.6", False),     # `latest` on 2026-12-04
])
def test_electerm_after_aak_update(tmp_path: Path, version: str, fed: bool) -> None:
    _cache(ELECTERM)
    root = _npm_lock(tmp_path, "electerm", version)
    assert bool(_known(root, ELECTERM)) is fed


def test_electerm_has_no_pin(tmp_path: Path) -> None:
    root = _npm_lock(tmp_path, "electerm", "5.8.0")
    assert not [f for f in run_scan(root).findings if ELECTERM in (f.evidence + " ".join(f.cve_references))]
    assert not [p for p in mcp_cve_pins_2026_07._PINS if "electerm" in p.names]
    assert not [p for p in container_image_pins._PINS if "electerm" in p.image]
    assert _names_cve(ELECTERM) == []


# ---- the WordPress plugins, out of scope ----------------------------------------------------


@pytest.mark.parametrize("cve", OUT_OF_SCOPE)
def test_wordpress_plugins_have_no_rule(cve: str) -> None:
    assert _names_cve(cve) == []


@pytest.mark.parametrize(("name", "text"), [
    ("package.json", json.dumps({"dependencies": {"ai-engine": "3.9.4"}})),
    ("requirements.txt", "ai-engine==0.0.1\n"),       # another project's 0.0.1 of 2020
    ("composer.json", json.dumps({"require": {"wpackagist-plugin/ai-engine": "3.9.4",
                                              "wpackagist-plugin/miniorange-secure-mcp-server": "1.5.8"}})),
])
def test_wordpress_plugin_names_report_nothing(tmp_path: Path, name: str, text: str) -> None:
    root = _write(tmp_path, name, text)
    assert not [f for f in run_scan(root).findings
                if set(OUT_OF_SCOPE) & set(f.cve_references) or any(c in f.evidence for c in OUT_OF_SCOPE)]


# ---- the ledger -----------------------------------------------------------------------------


# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): #1283 to #1292")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-04 records section is missing"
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
    if rule_id is not None:
        assert f"`{rule_id}`" in rows[0] and "**New " in rows[0]
        assert "out of scope" not in rows[0].lower()
    elif cve in OUT_OF_SCOPE:
        assert "**Out of scope**" in rows[0]
    else:
        assert f"`{KNOWN}`" in rows[0] and "out of scope" not in rows[0].lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(
        cve for cve, _rule in ISSUES.values())


@pytest.mark.parametrize("issue", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(issue: str) -> None:
    cve, _rule = ISSUES[issue]
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and issue in h]


@pytest.mark.parametrize("issue", sorted(i for i, (_c, r) in ISSUES.items() if r is not None))
def test_each_new_rule_names_its_record(issue: str) -> None:
    cve, rule_id = ISSUES[issue]
    assert rule_id is not None and _names_cve(cve) == [rule_id]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-04 (LABEL): #1283 to #1292, one new version pin, two new image pins, one "
        "record left to the advisory feed and two out of scope")
    assert len(NEW) == 3 and all(rule_id in RULES for rule_id in NEW)


def test_the_section_sits_above_the_2026_12_03_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-03 ")


def test_the_ledger_does_not_name_an_unledgered_litellm_record() -> None:
    """GHSA-v4p8-mg3p-g94g, the record behind LiteLLM's allowlist, is not this batch's; naming its
    CVE id here would hide it from the watcher's dedup."""
    assert "CVE-2026-42271" not in _ledger_section()
