"""2026-12-10: issues 1389 to 1393, the 12 records with the highest CVSS scores that a dry run
of the watcher with its caps lifted held back, and five more context-mode records it held once the
context-mode pin was in.

* New pin-table rules: @mobilenext/mobile-mcp (CVE-2026-108391, issue 1390), auth-fetch-mcp
  (CVE-2026-77625, issue 1393), pydantic-ai-harness (CVE-2026-148141), pydantic-ai and
  pydantic-ai-slim (CVE-2026-148142), litellm's public MCP hub (CVE-2026-147683) and
  context-mode (CVE-2026-147799).
* New image rules: Turbo EA's MCP server (CVE-2026-68556, issue 1392) and Hermes Agent's gateway
  (CVE-2026-144411).
* CVE-2026-149102 joins the MetaMCP image rule on tags from 2.2.0, and SiYuan's MCP pdf tool
  (CVE-2026-147633) the SiYuan rule with the same 3.8.12 fix, on tags from 3.8.9.
* CVE-2026-147797, CVE-2026-147795, CVE-2026-147798, CVE-2026-147800 and CVE-2026-147796 join the
  context-mode rule, which 2.0.0 fixes for all six; its evidence names each from the release its
  code arrives in.
* Left to the advisory feed: two LiteLLM router records (CVE-2026-147680, issue 1391, and
  CVE-2026-147681), which `aak update` reads from NVD, and LLM Council (CVE-2026-77304), which the
  bundled feed already holds.
* Out of scope: Cursor (CVE-2026-149027, issue 1389), Witsy (CVE-2026-149091), Autodesk's Revit
  MCP connector (CVE-2026-135466) and Pixelorama-MCP (CVE-2026-147567).

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-10. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LIMITS = HERE / "fixtures" / "limitations"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
# The records are days to months old; the watcher's own 168-hour window would miss some.
WIDE_WINDOW_HOURS = 24 * 400

CURSOR, MOBILE, ROUTER, TURBO, AUTHFETCH = (
    "CVE-2026-149027", "CVE-2026-108391", "CVE-2026-147680", "CVE-2026-68556", "CVE-2026-77625")
WITSY, HARNESS, HERMES, METAMCP, REVIT, PYDANTIC = (
    "CVE-2026-149091", "CVE-2026-148141", "CVE-2026-144411", "CVE-2026-149102", "CVE-2026-135466",
    "CVE-2026-148142")
PIXELORAMA, CONTEXTMODE, SIYUAN, FALLBACKS, COUNCIL, MCPHUB = (
    "CVE-2026-147567", "CVE-2026-147799", "CVE-2026-147633", "CVE-2026-147681", "CVE-2026-77304",
    "CVE-2026-147683")
CTX_SSRF, CTX_BUNDLE, CTX_BUILD, CTX_SESSION, CTX_READ = (
    "CVE-2026-147797", "CVE-2026-147795", "CVE-2026-147798", "CVE-2026-147800", "CVE-2026-147796")
# The records that join the context-mode rule, with the release each one's code arrives in.
CTX_JOINED: dict[str, str] = {
    CTX_SSRF: "1.0.104", CTX_BUNDLE: "1.0.127", CTX_BUILD: "1.0.0", CTX_SESSION: "1.0.0", CTX_READ: "1.0.164"}
# ... and the release before it, which the record's code is not in.
CTX_BEFORE: dict[str, str] = {
    CTX_SSRF: "1.0.103", CTX_BUNDLE: "1.0.126", CTX_BUILD: "0.9.22", CTX_SESSION: "0.9.22", CTX_READ: "1.0.163"}
CTX_ALL = (CONTEXTMODE, CTX_SSRF, CTX_BUNDLE, CTX_BUILD, CTX_SESSION, CTX_READ)
# Two records of 2026-12-16 joined the rule from 0.9.18 (tests/test_cve_batch_2026_12_16.py
# checks them); this batch's tests read past them.
CTX_LATER = ("CVE-2026-150231", "CVE-2026-150232")

MOBILE_PIN = "AAK-MCP-MOBILEMCP-CVE-2026-108391-001"
AUTHFETCH_PIN = "AAK-MCP-AUTHFETCH-CVE-2026-77625-001"
HARNESS_PIN = "AAK-PYDANTICAI-HARNESS-CVE-2026-148141-001"
PYDANTIC_PIN = "AAK-PYDANTICAI-CVE-2026-148142-001"
MCPHUB_PIN = "AAK-MCP-LITELLM-CVE-2026-147683-001"
CONTEXTMODE_PIN = "AAK-MCP-CONTEXTMODE-CVE-2026-147799-001"
TURBO_PIN = "AAK-MCP-TURBOEA-CVE-2026-68556-001"
HERMES_PIN = "AAK-HERMES-CVE-2026-144411-001"
SIYUAN_PIN = "AAK-MCP-SIYUAN-CVE-2026-145600-001"
METAMCP_PIN = "AAK-MCP-METAMCP-CVE-2026-79538-001"
OLD_AUTHFETCH_PIN = "AAK-MCP-AUTHFETCH-CVE-2026-49857-001"
STDIO_PIN = "AAK-MCP-LITELLM-CVE-2026-136535-001"
TABLE_PINS = (MOBILE_PIN, AUTHFETCH_PIN, HARNESS_PIN, PYDANTIC_PIN, MCPHUB_PIN, CONTEXTMODE_PIN)
IMAGE_PINS = (TURBO_PIN, HERMES_PIN)
NEW_RULES = (*TABLE_PINS, *IMAGE_PINS)

# record -> the issue the watcher filed it under.
ISSUES: dict[str, str] = {
    CURSOR: "#1389", MOBILE: "#1390", ROUTER: "#1391", TURBO: "#1392", AUTHFETCH: "#1393",
    WITSY: "not filed", HARNESS: "not filed", HERMES: "not filed", METAMCP: "not filed",
    REVIT: "not filed", PYDANTIC: "not filed", PIXELORAMA: "not filed", CONTEXTMODE: "not filed",
    SIYUAN: "not filed", FALLBACKS: "not filed", COUNCIL: "not filed", MCPHUB: "not filed",
    **{cve: "not filed" for cve in CTX_JOINED},
}
OUT_OF_SCOPE = (CURSOR, WITSY, REVIT, PIXELORAMA)
FEED_ONLY = (ROUTER, FALLBACKS, COUNCIL)
RULE_OF: dict[str, str] = {
    MOBILE: MOBILE_PIN, AUTHFETCH: AUTHFETCH_PIN, HARNESS: HARNESS_PIN, PYDANTIC: PYDANTIC_PIN,
    MCPHUB: MCPHUB_PIN, CONTEXTMODE: CONTEXTMODE_PIN, TURBO: TURBO_PIN, HERMES: HERMES_PIN,
}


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


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "app", "dependencies": {name: version}}))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}))


def _pins(root: Path, rule_id: str) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == rule_id]


def _image(root: Path, ref: str) -> list[Finding]:
    _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")
    return container_image_pins.scan(root)[0]


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading NVD's records of this batch."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: level for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (CURSOR, "disclosure@vulncheck.com",
     "Cursor through 3.9.8 contains a user interface misrepresentation vulnerability in the mcp/install"),
    (MOBILE, "security-advisories@github.com",
     "Mobile Next is an MCP server for mobile development and automation. Prior to 0.0.51"),
    (ROUTER, "disclosure@vulncheck.com", "LiteLLM proxy from 1.63.2 before 1.103.0 adds deployments"),
    (TURBO, "security-advisories@github.com",
     "Turbo EA is a source-available enterprise architecture management solution. Prior to 1.64.4"),
    (AUTHFETCH, "security-advisories@github.com",
     "auth-fetch-mcp is an MCP server that lets AI assistants fetch content from authenticated web pages. "
     "Prior to 3.0.3"),
    (WITSY, "disclosure@vulncheck.com", "Witsy through 3.5.2 contains a remote code execution vulnerability"),
    (HARNESS, "7cec5f2f-3032-4006-8740-31f605ffab5f",
     "Pydantic AI Harness's PlaywrightBrowser and CDPBrowser apply an egress policy"),
    (HERMES, "security-advisories@github.com",
     "Hermes Agent is an open-source autonomous AI agent built by Nous Research"),
    (METAMCP, "disclosure@vulncheck.com", "MetaMCP through 2.4.22 contains an authorization bypass vulnerability"),
    (REVIT, "psirt@autodesk.com", "A local process running as the same user as Revit can impersonate a Revit instance"),
    (PYDANTIC, "7cec5f2f-3032-4006-8740-31f605ffab5f",
     "When an application adds a value to an MCP App tool's arguments in a capability hook"),
    (PIXELORAMA, "cna@vuldb.com", "A weakness has been identified in abidoo22 Pixelorama-MCP up to 19168b97"),
    (CONTEXTMODE, "disclosure@vulncheck.com",
     "context-mode before 2.0.0 contains an incorrect authorization vulnerability"),
    (SIYUAN, "disclosure@vulncheck.com",
     "SiYuan before 3.8.12 contains a denial of service vulnerability in the MCP embedded-image tool"),
    (FALLBACKS, "disclosure@vulncheck.com",
     "BerriAI LiteLLM from 1.80.15 before 1.108.0 contains an authorization bypass vulnerability"),
    (COUNCIL, "security-advisories@github.com",
     "LLM Council is a multi-LLM council system with peer review and synthesis. From 0.22.0 until 0.39.0"),
    (MCPHUB, "disclosure@vulncheck.com",
     "BerriAI LiteLLM from 1.81.9 before 1.89.0 contains an information disclosure vulnerability"),
    (CTX_SSRF, "disclosure@vulncheck.com",
     "context-mode before 2.0.0 contains a server-side request forgery vulnerability in the classifyIp guard"),
    (CTX_BUNDLE, "disclosure@vulncheck.com",
     "context-mode before 2.0.0 contains an inclusion of functionality from untrusted control sphere"),
    (CTX_BUILD, "disclosure@vulncheck.com",
     "context-mode 1.0.0 before 2.0.0 contains an OS command injection vulnerability in the build tool redirect"),
    (CTX_SESSION, "disclosure@vulncheck.com",
     "context-mode before 2.0.0 contains a prompt injection vulnerability in its session event extraction"),
    (CTX_READ, "disclosure@vulncheck.com",
     "context-mode from 1.0.164 before 2.0.0 contains a project containment bypass vulnerability"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


def test_nvd_names_the_fix_one_release_early_for_auth_fetch() -> None:
    """NVD: fixed in 3.0.3. The advisory's remediation update moved the range to 3.0.3 and earlier."""
    assert "Prior to 3.0.3" in _text(AUTHFETCH) and _text(AUTHFETCH).endswith("This issue is fixed in version 3.0.3.")
    assert _pin_row(AUTHFETCH_PIN).floor == (3, 0, 4)


# ---- the rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(("rule_id", "cve", "severity"), [
    (MOBILE_PIN, MOBILE, Severity.HIGH), (AUTHFETCH_PIN, AUTHFETCH, Severity.HIGH),
    (HARNESS_PIN, HARNESS, Severity.HIGH), (PYDANTIC_PIN, PYDANTIC, Severity.MEDIUM),
    (MCPHUB_PIN, MCPHUB, Severity.MEDIUM),
    (TURBO_PIN, TURBO, Severity.HIGH), (HERMES_PIN, HERMES, Severity.HIGH),
])
def test_rule_metadata(rule_id: str, cve: str, severity: Severity) -> None:
    rule = RULES[rule_id]
    assert rule.cve_references == [cve] and rule.severity is severity
    assert "<" not in rule.title and rule.limitations


def test_the_context_mode_rule_carries_six_records_at_the_highest_level() -> None:
    """One fix (2.0.0), one row: the rule takes HIGH from CVE-2026-147797 (8.2), the highest."""
    rule = RULES[CONTEXTMODE_PIN]
    assert rule.cve_references == [*CTX_ALL, *CTX_LATER] and rule.severity is Severity.HIGH
    assert "<" not in rule.title and "below 2.0.0" in rule.title
    limitations = " ".join(rule.limitations.split())
    assert ("CVE-2026-147798 and CVE-2026-147800 from 1.0.0, CVE-2026-147797 from 1.0.104, CVE-2026-147795 "
            "from 1.0.127 and CVE-2026-147796 from 1.0.164") in limitations
    assert "only CVE-2026-147799, a MEDIUM record, applies" in limitations


def test_the_auth_fetch_rule_names_the_rebinding_advisory() -> None:
    assert RULES[AUTHFETCH_PIN].incident_references == ["GHSA-67hq-w896-f782"]


def test_mcp_surfaces_and_the_two_that_are_not() -> None:
    for rule_id in (HARNESS_PIN, HERMES_PIN):
        assert RULES[rule_id].owasp_mcp_references == [], rule_id
    for rule_id in (MOBILE_PIN, AUTHFETCH_PIN, PYDANTIC_PIN, MCPHUB_PIN, CONTEXTMODE_PIN, TURBO_PIN):
        assert RULES[rule_id].owasp_mcp_references, rule_id


@pytest.mark.parametrize("rule_id", TABLE_PINS)
def test_pin_table_rules_end_on_the_cap_sentence_and_are_fixable(rule_id: str) -> None:
    assert RULES[rule_id].limitations.endswith(CAP_ENDING)
    assert rule_id in PIN_TABLE_FIXABLE


@pytest.mark.parametrize("rule_id", IMAGE_PINS)
def test_image_rules_say_where_they_stop(rule_id: str) -> None:
    assert RULES[rule_id].limitations.startswith("Reads image references only")
    assert rule_id not in PIN_TABLE_FIXABLE


def test_the_older_auth_fetch_rule_points_at_the_new_one() -> None:
    assert AUTHFETCH_PIN in RULES[OLD_AUTHFETCH_PIN].limitations


def test_the_siyuan_rule_names_the_joined_record() -> None:
    """One fix (3.8.12), one rule: CVE-2026-147633 joins the 145600 rule and the rule keeps HIGH.
    CVE-2026-147635 joined it later the same day (tests/test_cve_batch_2026_12_10_b.py)."""
    rule = RULES[SIYUAN_PIN]
    assert rule.cve_references == ["CVE-2026-145600", SIYUAN, "CVE-2026-147635"]
    assert rule.severity is Severity.HIGH and SIYUAN in rule.description
    assert "from 3.8.9 a cyclic PDF page tree crashes the kernel" in rule.title
    assert "v3.8.12-alpha.1 (2026-11-21), built before the PDF fix, reads as 3.8.12 and is not reported" in (
        " ".join(rule.limitations.split()))
    assert "AAK-MCP-SIYUAN-CVE-2026-147633-001" not in RULES


def test_the_metamcp_rule_names_the_joined_record() -> None:
    """CVE-2026-149103 joined it later the same day (tests/test_cve_batch_2026_12_10_b.py), and
    CVE-2026-149104 on 2026-12-12 (tests/test_cve_batch_2026_12_12.py)."""
    rule = RULES[METAMCP_PIN]
    assert rule.cve_references == ["CVE-2026-79538", "CVE-2026-79537", METAMCP, "CVE-2026-149103",
                                   "CVE-2026-149104"]
    assert rule.severity is Severity.CRITICAL and METAMCP in rule.description
    assert "API keys made for other users" in rule.title


def _pin_row(rule_id: str) -> Any:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]
    return row


@pytest.mark.parametrize(("rule_id", "names", "floor", "introduced", "ecosystem"), [
    (MOBILE_PIN, ("@mobilenext/mobile-mcp",), (0, 0, 51), (0, 0, 18), "js"),
    (AUTHFETCH_PIN, ("auth-fetch-mcp",), (3, 0, 4), (3, 0, 1), "js"),
    (HARNESS_PIN, ("pydantic-ai-harness",), (0, 80, 0), (0, 24, 0), "py"),
    (PYDANTIC_PIN, ("pydantic-ai", "pydantic-ai-slim"), (2, 80, 0), (2, 57, 0), "py"),
    (MCPHUB_PIN, ("litellm",), (1, 89, 0), (1, 81, 9), "py"),
    (CONTEXTMODE_PIN, ("context-mode",), (2, 0, 0), (0, 9, 18), "js"),
])
def test_pin_rows(rule_id: str, names: tuple[str, ...], floor: tuple[int, ...],
                  introduced: tuple[int, ...], ecosystem: str) -> None:
    row = _pin_row(rule_id)
    assert (row.names, row.floor, row.introduced, row.ecosystem) == (names, floor, introduced, ecosystem)
    assert row.requires_version and not row.requires_arg
    assert bool(row.records) is (rule_id == CONTEXTMODE_PIN)


def test_the_context_mode_row_starts_each_record_at_its_own_release() -> None:
    records = [(cve, lo) for cve, lo in _pin_row(CONTEXTMODE_PIN).records if cve not in CTX_LATER]
    starts = {cve: ".".join(map(str, lo)) for cve, lo in records}
    assert starts == {CONTEXTMODE: "0.9.18", **CTX_JOINED}
    assert [cve for cve, _ in records] == [
        CONTEXTMODE, CTX_BUILD, CTX_SESSION, CTX_SSRF, CTX_BUNDLE, CTX_READ]


def _image_rows(rule_id: str) -> list[Any]:
    return [p for p in container_image_pins._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize(("rule_id", "image", "floor", "introduced"), [
    (TURBO_PIN, "ghcr.io/vincentmakes/turbo-ea/mcp-server", (1, 64, 4), None),
    (HERMES_PIN, "nousresearch/hermes-agent", (2026, 9, 7), (2026, 8, 13)),
])
def test_image_rows(rule_id: str, image: str, floor: tuple[int, ...], introduced: tuple[int, ...] | None) -> None:
    (row,) = _image_rows(rule_id)
    assert (row.image, row.floor, row.introduced, row.floating_affected) == (image, floor, introduced, False)


def test_the_siyuan_rows_split_at_3_8_9() -> None:
    """The 3.8.6 split is CVE-2026-147635's, which joined later the same day."""
    rows = _image_rows(SIYUAN_PIN)
    assert [(r.introduced, r.floor, r.floating_affected, r.cves) for r in rows] == [
        ((3, 7, 3), (3, 8, 6), False, ("CVE-2026-145600",)),
        ((3, 8, 6), (3, 8, 9), False, ("CVE-2026-145600", "CVE-2026-147635")),
        ((3, 8, 9), (3, 8, 12), False, ("CVE-2026-145600", SIYUAN, "CVE-2026-147635")),
    ]


def test_the_metamcp_rows_split_at_2_2_0() -> None:
    rows = _image_rows(METAMCP_PIN)
    assert [(r.introduced, r.floor, r.floating_affected, r.cves) for r in rows] == [
        (None, (2, 2, 0), False, ("CVE-2026-79538", "CVE-2026-79537")),
        ((2, 2, 0), (2, 4, 23), True, ("CVE-2026-79538", "CVE-2026-79537", METAMCP, "CVE-2026-149103",
                                       "CVE-2026-149104")),
    ]


# ---- the version tables ---------------------------------------------------------------------


@pytest.mark.parametrize(("version", "reported"), [
    ("0.0.17", False), ("0.0.18", True), ("0.0.50", True), ("0.0.51", False), ("1.0.21", False)])
def test_mobile_mcp_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _package_json(tmp_path, "@mobilenext/mobile-mcp", version)
    assert _pins(root, MOBILE_PIN) == ([MOBILE_PIN] if reported else [])


def test_mobile_mcp_launches(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "npx", "-y", "@mobilenext/mobile-mcp@0.0.50", "--port", "3000"),
                 MOBILE_PIN) == [MOBILE_PIN]
    # A stdio launch of an affected release is reported too: the rule reads the version.
    assert _pins(_mcp(tmp_path / "b", "npx", "-y", "@mobilenext/mobile-mcp@0.0.50"), MOBILE_PIN) == [MOBILE_PIN]
    assert _pins(_mcp(tmp_path / "c", "npx", "-y", "@mobilenext/mobile-mcp", "--port", "3000"), MOBILE_PIN) == []
    # npm's unscoped `mobile-mcp` is another project.
    assert _pins(_package_json(tmp_path / "d", "mobile-mcp", "0.0.50"), MOBILE_PIN) == []


@pytest.mark.parametrize(("version", "rules"), [
    ("3.0.0", [OLD_AUTHFETCH_PIN]), ("3.0.1", [AUTHFETCH_PIN, OLD_AUTHFETCH_PIN]), ("3.0.2", [AUTHFETCH_PIN]),
    ("3.0.3", [AUTHFETCH_PIN]), ("3.0.4", []), ("4.0.0", [])])
def test_auth_fetch_versions(tmp_path: Path, version: str, rules: list[str]) -> None:
    root = _package_json(tmp_path, "auth-fetch-mcp", version)
    found = sorted(f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]
                   if f.rule_id in (AUTHFETCH_PIN, OLD_AUTHFETCH_PIN))
    assert found == sorted(rules)


@pytest.mark.parametrize(("line", "reported"), [
    ("pydantic-ai-harness==0.23.0", False), ("pydantic-ai-harness==0.24.0", True),
    ("pydantic-ai-harness==0.79.0", True), ("pydantic-ai-harness==0.80.0", False),
    ("pydantic-ai-harness", False)])
def test_harness_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, HARNESS_PIN) == ([HARNESS_PIN] if reported else [])


@pytest.mark.parametrize(("line", "reported"), [
    ("pydantic-ai==2.56.0", False), ("pydantic-ai==2.57.0", True), ("pydantic-ai-slim[mcp]==2.79.0", True),
    ("pydantic-ai==2.80.0", False), ("pydantic-ai-slim==2.80.0", False), ("pydantic-ai", False)])
def test_pydantic_ai_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, PYDANTIC_PIN) == ([PYDANTIC_PIN] if reported else [])


@pytest.mark.parametrize(("line", "reported"), [
    ("litellm==1.81.8", False), ("litellm==1.81.9", True), ("litellm==1.81.9.dev1", True),
    ("litellm==1.88.6", True), ("litellm==1.89.0", False), ("litellm==1.113.1", False), ("litellm", False)])
def test_litellm_mcp_hub_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, MCPHUB_PIN) == ([MCPHUB_PIN] if reported else [])


def test_every_release_the_hub_rule_reports_fires_the_stdio_rule(tmp_path: Path) -> None:
    for version in ("1.81.9", "1.88.6"):
        root = _write(tmp_path / version, "requirements.txt", f"litellm=={version}\n")
        found = {f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]}
        assert {MCPHUB_PIN, STDIO_PIN} <= found


@pytest.mark.parametrize(("version", "reported"), [
    ("0.9.17", False), ("0.9.18", True), ("1.0.169", True), ("2.0.0-next.5", False), ("2.0.0", False),
    ("2.2.11", False)])
def test_context_mode_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _package_json(tmp_path, "context-mode", version)
    assert _pins(root, CONTEXTMODE_PIN) == ([CONTEXTMODE_PIN] if reported else [])


def _named(findings: list[Finding]) -> list[str]:
    (finding,) = [f for f in findings if f.rule_id == CONTEXTMODE_PIN]
    return sorted(set(evidence_cves(finding.evidence)) - set(CTX_LATER))


@pytest.mark.parametrize(("version", "named"), [
    ("0.9.18", {CONTEXTMODE}), ("0.9.22", {CONTEXTMODE}),
    ("1.0.0", {CONTEXTMODE, CTX_BUILD, CTX_SESSION}),
    ("1.0.103", {CONTEXTMODE, CTX_BUILD, CTX_SESSION}),
    ("1.0.104", {CONTEXTMODE, CTX_BUILD, CTX_SESSION, CTX_SSRF}),
    ("1.0.126", {CONTEXTMODE, CTX_BUILD, CTX_SESSION, CTX_SSRF}),
    ("1.0.127", {CONTEXTMODE, CTX_BUILD, CTX_SESSION, CTX_SSRF, CTX_BUNDLE}),
    ("1.0.163", {CONTEXTMODE, CTX_BUILD, CTX_SESSION, CTX_SSRF, CTX_BUNDLE}),
    ("1.0.164", set(CTX_ALL)), ("1.0.169", set(CTX_ALL)),
    ("^1.0.100", set(CTX_ALL)), (">=1.0.150 <1.0.164", set(CTX_ALL) - {CTX_READ}),
    ("~0.9.20", {CONTEXTMODE})])
def test_the_evidence_names_each_record_from_its_own_release(tmp_path: Path, version: str,
                                                             named: set[str]) -> None:
    findings = mcp_cve_pins_2026_07.scan(_package_json(tmp_path, "context-mode", version))[0]
    assert _named(findings) == sorted(named)


@pytest.mark.parametrize(("lockfile", "named"), [
    ("1.0.127", set(CTX_ALL) - {CTX_READ}), ("0.9.18", {CONTEXTMODE})])
def test_a_lockfile_names_the_records_of_its_release(tmp_path: Path, lockfile: str, named: set[str]) -> None:
    _write(tmp_path, "package.json", json.dumps({"name": "app", "dependencies": {"context-mode": "*"}}))
    _write(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"context-mode": "*"}},
                     "node_modules/context-mode": {"version": lockfile}}}))
    findings = mcp_cve_pins_2026_07.scan(tmp_path)[0]
    assert _named([f for f in findings if f.file_path == "package-lock.json"]) == sorted(named)


def test_a_launch_names_the_records_of_its_release(tmp_path: Path) -> None:
    findings = mcp_cve_pins_2026_07.scan(_mcp(tmp_path, "npx", "-y", "context-mode@1.0.0"))[0]
    assert _named(findings) == sorted({CONTEXTMODE, CTX_BUILD, CTX_SESSION})


def test_other_pins_name_no_record(tmp_path: Path) -> None:
    """`records` is empty on a row that carries one record, so its evidence is what it was.
    (mcp-atlassian's rows took `records` on 2026-12-16.)"""
    assert CONTEXTMODE_PIN in [p.rule_id for p in mcp_cve_pins_2026_07._PINS if p.records]
    assert not _pin_row(AUTHFETCH_PIN).records
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(_package_json(tmp_path, "auth-fetch-mcp", "3.0.2"))[0]
                  if f.rule_id == AUTHFETCH_PIN]
    assert "Affected by:" not in finding.evidence


def test_the_pins_keep_to_their_registry(tmp_path: Path) -> None:
    """PyPI's `context-mode` and npm's `litellm` are other projects."""
    assert _pins(_write(tmp_path / "a", "requirements.txt", "context-mode==1.0.169\n"), CONTEXTMODE_PIN) == []
    assert _pins(_package_json(tmp_path / "b", "litellm", "1.88.6"), MCPHUB_PIN) == []
    assert _pins(_mcp(tmp_path / "c", "npx", "-y", "context-mode"), CONTEXTMODE_PIN) == []


# ---- the image tags -------------------------------------------------------------------------


def _tag_ids(tmp_path: Path, ref: str, rule_id: str) -> list[str]:
    return [f.rule_id for f in _image(tmp_path, ref) if f.rule_id == rule_id]


@pytest.mark.parametrize(("tag", "reported"), [
    ("0.70.0", True), ("1.64.3", True), ("1.64.4", False), ("2.239.1", False), ("1.63", True), ("1.64", False),
    ("0", False), ("latest", False), ("${TURBO_EA_TAG:-latest}", False), ("${TURBO_EA_TAG:-1.64.3}", False)])
def test_turbo_ea_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    ref = f"ghcr.io/vincentmakes/turbo-ea/mcp-server:{tag}"
    assert _tag_ids(tmp_path, ref, TURBO_PIN) == ([TURBO_PIN] if reported else [])


def test_turbo_ea_untagged_is_quiet(tmp_path: Path) -> None:
    assert _tag_ids(tmp_path, "ghcr.io/vincentmakes/turbo-ea/mcp-server", TURBO_PIN) == []


@pytest.mark.parametrize(("tag", "reported"), [
    ("v2026.8.3", False), ("v2026.8.13", True), ("v2026.8.16.2", True), ("v2026.8.31", True),
    ("v2026.9.7", False), ("v2026.9.24", False), ("v0.21.6", False), ("v1.0.0", False), ("latest", False),
    ("canary.20261130T212020Z-v0.23.5", False)])
def test_hermes_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    assert _tag_ids(tmp_path, f"nousresearch/hermes-agent:{tag}", HERMES_PIN) == ([HERMES_PIN] if reported else [])


def test_hermes_on_pypi_is_not_this_rule(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt", "hermes-agent==0.19.0\n")
    assert HERMES_PIN not in {f.rule_id for f in run_scan(root).findings}


@pytest.mark.parametrize(("tag", "named"), [
    ("v3.7.2", None), ("v3.7.3", False), ("v3.8.8", False), ("v3.8.9-beta.6", True), ("v3.8.9", True),
    ("v3.8.11", True), ("v3.8.12-alpha.1", None), ("v3.8.12", None), ("v3.9.0", None), ("latest", None)])
def test_siyuan_tags_name_the_joined_record_from_3_8_9(tmp_path: Path, tag: str, named: bool | None) -> None:
    """None: the rule is quiet. Otherwise it reports CVE-2026-145600, and names the joined record
    from 3.8.9, its pre-releases included."""
    found = [f for f in _image(tmp_path, f"b3log/siyuan:{tag}") if f.rule_id == SIYUAN_PIN]
    if named is None:
        assert found == []
        return
    (finding,) = found
    assert finding.severity is Severity.HIGH and "CVE-2026-145600" in finding.evidence
    assert (SIYUAN in finding.evidence) is named


@pytest.mark.parametrize(("tag", "names_it"), [
    ("2.0.6", False), ("2.1.1", False), ("2.1", False), ("2.2.0", True), ("2.2", True), ("2.4.22", True),
    ("latest", True)])
def test_metamcp_tags_name_the_joined_record_from_2_2_0(tmp_path: Path, tag: str, names_it: bool) -> None:
    (finding,) = [f for f in _image(tmp_path, f"ghcr.io/metatool-ai/metamcp:{tag}") if f.rule_id == METAMCP_PIN]
    assert "CVE-2026-79538" in finding.evidence and (METAMCP in finding.evidence) is names_it


@pytest.mark.parametrize("tag", ["2.4", "2.4.23", "2"])
def test_metamcp_quiet_tags_stay_quiet(tmp_path: Path, tag: str) -> None:
    assert _tag_ids(tmp_path, f"ghcr.io/metatool-ai/metamcp:{tag}", METAMCP_PIN) == []


# ---- the fixtures ---------------------------------------------------------------------------


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-108391-mobile-mcp", MOBILE_PIN), ("cve-2026-77625-auth-fetch-mcp", AUTHFETCH_PIN),
    ("cve-2026-68556-turbo-ea", TURBO_PIN), ("cve-2026-148141-pydantic-ai-harness", HARNESS_PIN),
    ("cve-2026-148142-pydantic-ai", PYDANTIC_PIN), ("cve-2026-147683-litellm", MCPHUB_PIN),
    ("cve-2026-147799-context-mode", CONTEXTMODE_PIN), ("cve-2026-144411-hermes-agent", HERMES_PIN)])
def test_fixtures(folder: str, rule_id: str) -> None:
    assert rule_id in {f.rule_id for f in run_scan(CVES / folder / "vulnerable").findings}
    assert rule_id not in {f.rule_id for f in run_scan(CVES / folder / "negative").findings}


@pytest.mark.parametrize("cve", sorted(CTX_JOINED))
def test_context_mode_fixtures_at_each_records_edge(cve: str) -> None:
    """vulnerable/ declares the release the record's code arrives in, negative/ the one before:
    the rule fires on both (both are below 2.0.0), and only the first names the record."""
    folder = CVES / f"cve-2026-{cve.rsplit('-', 1)[1]}-context-mode"
    for case, version in (("vulnerable", CTX_JOINED[cve]), ("negative", CTX_BEFORE[cve])):
        assert json.loads((folder / case / "package.json").read_text())["dependencies"] == {"context-mode": version}
    assert cve in _named(run_scan(folder / "vulnerable").findings)
    assert cve not in _named(run_scan(folder / "negative").findings)


def test_siyuan_fixtures() -> None:
    """vulnerable/ is v3.8.9, where the pdf tool arrives; negative/ v3.8.8, which the rule reports
    for CVE-2026-145600 alone."""
    def evidence(case: str) -> str:
        (finding,) = [f for f in run_scan(CVES / "cve-2026-147633-siyuan" / case).findings
                      if f.rule_id == SIYUAN_PIN]
        return finding.evidence
    assert SIYUAN in evidence("vulnerable") and SIYUAN not in evidence("negative")


def test_metamcp_fixtures() -> None:
    def evidence(case: str) -> str:
        (finding,) = [f for f in run_scan(CVES / "cve-2026-149102-metamcp" / case).findings
                      if f.rule_id == METAMCP_PIN]
        return finding.evidence
    assert METAMCP in evidence("vulnerable") and METAMCP not in evidence("negative")


@pytest.mark.parametrize("rule_id", (*NEW_RULES, SIYUAN_PIN))
def test_limitation_pairs(rule_id: str) -> None:
    def fires(case: str) -> bool:
        return any(f.rule_id == rule_id for f in run_scan(LIMITS / rule_id / case, rules=[rule_id]).findings)
    assert fires("positive") and not fires("blind_spot")


# ---- the advisory feed ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (ROUTER, [("PyPI", "litellm", "packageURL")]), (FALLBACKS, [("PyPI", "litellm", "packageURL")]),
    (MCPHUB, [("PyPI", "litellm", "packageURL")]),
    (HARNESS, [("PyPI", "pydantic-ai-harness", "collectionURL")]),
    (PYDANTIC, [("PyPI", "pydantic-ai", "collectionURL"), ("PyPI", "pydantic-ai-slim", "collectionURL")]),
    (CONTEXTMODE, [("npm", "context-mode", "packageURL")]), (SIYUAN, [("npm", "SiYuan", "packageURL")]),
    (CTX_SESSION, [("npm", "context-mode", "packageURL")]),
    *((cve, [("npm", "context-mode", "collectionURL")]) for cve in (CTX_SSRF, CTX_BUNDLE, CTX_BUILD, CTX_READ)),
    *((cve, []) for cve in (CURSOR, MOBILE, TURBO, AUTHFETCH, WITSY, HERMES, METAMCP, REVIT, PIXELORAMA, COUNCIL)),
])
def test_what_nvd_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
def test_the_bundled_feed_holds_two_of_them() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    held = {cve for e in [*data["entries"], *data.get("nvd", [])] for cve in [e["id"], *e.get("aliases", [])]}
    assert {cve for cve in ISSUES if cve in held} == {MOBILE, COUNCIL}


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize(("version", "reported"), [
    ("0.21.0", False), ("0.22.0", True), ("0.38.2", True), ("0.39.0", False)])
def test_llm_council_from_the_bundled_feed(tmp_path: Path, version: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", f"llm-council-core=={version}\n")
    assert _feed(run_scan(root).findings).get(COUNCIL) == (Severity.MEDIUM if reported else None)


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize(("version", "feed", "pin"), [
    ("0.0.17", True, False), ("0.0.18", False, True), ("0.0.50", False, True), ("0.0.51", False, False)])
def test_mobile_mcp_from_the_bundled_feed(tmp_path: Path, version: str, feed: bool, pin: bool) -> None:
    """The bundled advisory starts at 0; on the pin's lines the feed's finding stands down."""
    findings = run_scan(_package_json(tmp_path, "@mobilenext/mobile-mcp", version)).findings
    assert (_feed(findings).get(MOBILE) == Severity.HIGH) is feed
    assert (MOBILE_PIN in {f.rule_id for f in findings}) is pin


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize("version", ["3.0.2", "3.0.3"])
def test_auth_fetch_feed_is_quiet_past_3_0_1(tmp_path: Path, version: str) -> None:
    findings = run_scan(_package_json(tmp_path, "auth-fetch-mcp", version)).findings
    assert [f.rule_id for f in findings if f.rule_id in (KNOWN, AUTHFETCH_PIN)] == [AUTHFETCH_PIN]


@pytest.mark.parametrize(("version", "feed"), [
    ("1.63.1", {}), ("1.63.2", {ROUTER: Severity.HIGH}), ("1.80.14", {ROUTER: Severity.HIGH}),
    ("1.80.15", {ROUTER: Severity.HIGH, FALLBACKS: Severity.MEDIUM}),
    ("1.102.9", {ROUTER: Severity.HIGH, FALLBACKS: Severity.MEDIUM}), ("1.103.0", {FALLBACKS: Severity.MEDIUM}),
    ("1.107.9", {FALLBACKS: Severity.MEDIUM}), ("1.108.0", {})])
def test_the_litellm_router_records_after_aak_update(tmp_path: Path, version: str, feed: dict[str, Severity]) -> None:
    _update()
    root = _write(tmp_path, "requirements.txt", f"litellm=={version}\n")
    found = _feed(run_scan(root).findings)
    assert {cve: found[cve] for cve in (ROUTER, FALLBACKS) if cve in found} == feed


@pytest.mark.parametrize(("line", "pin", "cve"), [
    ("litellm==1.88.6", MCPHUB_PIN, MCPHUB), ("pydantic-ai-harness==0.79.0", HARNESS_PIN, HARNESS),
    ("pydantic-ai==2.79.0", PYDANTIC_PIN, PYDANTIC)])
def test_the_feed_stands_down_on_the_pins_lines(tmp_path: Path, line: str, pin: str, cve: str) -> None:
    _update()
    root = _write(tmp_path, "requirements.txt", line + "\n")
    findings = run_scan(root).findings
    assert pin in {f.rule_id for f in findings} and cve not in _feed(findings)
    assert cve in _feed(run_scan(root, rules=[KNOWN]).findings)


@pytest.mark.parametrize(("version", "feed", "pin"), [
    ("0.9.17", {CONTEXTMODE: Severity.MEDIUM, CTX_SSRF: Severity.HIGH, CTX_BUNDLE: Severity.HIGH,
                CTX_SESSION: Severity.MEDIUM}, False),
    ("1.0.0", {}, True), ("1.0.169", {}, True), ("2.0.0", {}, False)])
def test_context_mode_after_aak_update(tmp_path: Path, version: str, feed: dict[str, Severity], pin: bool) -> None:
    """Four of NVD's six entries start at 0, so the feed reports 0.9.17, which has none of the
    code; from 0.9.18 it stands down on the rule's line, which names every record it reports."""
    _update()
    findings = run_scan(_package_json(tmp_path, "context-mode", version)).findings
    assert {cve: level for cve, level in _feed(findings).items() if cve in CTX_ALL} == feed
    assert (CONTEXTMODE_PIN in {f.rule_id for f in findings}) is pin


def test_the_feed_alone_reports_all_six_on_the_last_1x(tmp_path: Path) -> None:
    _update()
    root = _package_json(tmp_path, "context-mode", "1.0.169")
    assert {cve: level for cve, level in _feed(run_scan(root, rules=[KNOWN]).findings).items()} == {
        CONTEXTMODE: Severity.MEDIUM, CTX_SSRF: Severity.HIGH, CTX_BUNDLE: Severity.HIGH,
        CTX_BUILD: Severity.HIGH, CTX_SESSION: Severity.MEDIUM, CTX_READ: Severity.MEDIUM}


def test_npm_siyuan_after_aak_update(tmp_path: Path) -> None:
    """NVD's packageURL names npm `siyuan`, the plugin typings (1.3.0 the newest): every release
    of it is reported, a false positive the package map cannot override."""
    _update()
    findings = run_scan(_package_json(tmp_path, "siyuan", "1.3.0")).findings
    assert _feed(findings).get(SIYUAN) == Severity.MEDIUM


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1210", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the 22 saved records over a window wide
    enough to reach them. No issue is read (`owner_repo=None`), so issues 1389 to 1393 suppress
    nothing here: the ledger alone decides."""
    records = [_nvd(cve) for cve in ISSUES]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}],
            window_hours=WIDE_WINDOW_HOURS, now=NOW),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


# The 2026-12-10 (b) section cites six of this section's records, by id or through a rule id.
_LATER_B = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has not filed")


def test_without_this_section_the_watcher_would_file_all_22(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section, and the (b) section that cites it, cut out,
    the dry run files every record."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, _LATER_B):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


def test_the_watcher_reads_the_new_package_names() -> None:
    pinned = set(_watcher().pinned_packages())
    assert {("npm", "@mobilenext/mobile-mcp"), ("npm", "context-mode"), ("PyPI", "pydantic-ai-harness")} <= pinned


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-10 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1389 to #1393 "
                      r"and 17 the watcher has not filed")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-10 section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("record", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(record: str, issue: str) -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    assert row.rstrip().endswith(f"| {issue} |")
    if record in OUT_OF_SCOPE:
        assert "**Out of scope**, non-pinnable" in row
    elif record in FEED_ONLY:
        assert "**Advisory feed**" in row and "No pin" in row
    elif record == METAMCP:
        assert f"**Joins** `{METAMCP_PIN}` (CRITICAL)" in row
    elif record == SIYUAN:
        assert f"**Joins** `{SIYUAN_PIN}` (HIGH) on image tags from 3.8.9 below 3.8.12" in row
    elif record in CTX_JOINED:
        assert f"**Joins** `{CONTEXTMODE_PIN}` (HIGH), named from {CTX_JOINED[record]}," in row
    else:
        assert f"**New pin** `{RULE_OF[record]}` ({RULES[RULE_OF[record]].severity.name})" in row


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize(("record", "score"), [
    (CURSOR, "8.8"), (MOBILE, "8.7 (4.0)"), (ROUTER, "8.4"), (TURBO, "8.1"), (AUTHFETCH, "7.7 (4.0)"),
    (WITSY, "8.8"), (HARNESS, "7.5"), (HERMES, "7.2"), (METAMCP, "6.8"), (REVIT, "6.6"), (PYDANTIC, "6.5"),
    (PIXELORAMA, "6.3"), (CONTEXTMODE, "6.3"), (SIYUAN, "5.7"), (FALLBACKS, "5.4"), (COUNCIL, "5.3"),
    (MCPHUB, "5.3"), (CTX_SSRF, "8.2"), (CTX_BUNDLE, "7.8"), (CTX_BUILD, "7.5"), (CTX_SESSION, "6.3"),
    (CTX_READ, "5.5")])
def test_the_scores_in_the_rows(record: str, score: str) -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    assert row.startswith(f"| {record} | {score} | ")
    metrics = _nvd(record)["cve"]["metrics"]
    key, value = ("cvssMetricV40", score.split()[0]) if "(4.0)" in score else ("cvssMetricV31", score)
    assert str(metrics[key][0]["cvssData"]["baseScore"]) == value


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {CURSOR} (#1389): out of scope",
        f"### {MOBILE} (#1390): new pin",
        f"### {ROUTER} (#1391): left to the advisory feed",
        f"### {TURBO} (#1392): new image pin",
        f"### {AUTHFETCH} (#1393): new pin",
        f"### {HARNESS} (not filed): new pin",
        f"### {HERMES} (not filed): new image pin",
        f"### {METAMCP} (not filed): joins the MetaMCP image rule",
        f"### {WITSY} (not filed): out of scope",
        f"### {REVIT} (not filed): out of scope",
        f"### {PYDANTIC} (not filed): new pin",
        f"### {PIXELORAMA} (not filed): out of scope",
        f"### {CONTEXTMODE} (not filed): new pin",
        f"### {CTX_SSRF} (not filed): joins the context-mode rule",
        f"### {CTX_BUNDLE} (not filed): joins the context-mode rule",
        f"### {CTX_BUILD} (not filed): joins the context-mode rule",
        f"### {CTX_SESSION} (not filed): joins the context-mode rule",
        f"### {CTX_READ} (not filed): joins the context-mode rule",
        f"### {SIYUAN} (not filed): joins a SiYuan image rule",
        f"### {FALLBACKS} (not filed): left to the advisory feed",
        f"### {COUNCIL} (not filed): left to the advisory feed",
        f"### {MCPHUB} (not filed): new pin",
    ]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a record held for later must not appear. The
    others are ledgered already: the earlier LiteLLM, auth-fetch-mcp, Hermes and MetaMCP records
    the rulings cite."""
    named = set(_IDS.findall(_ledger_section()))
    ghsas = {"GHSA-7fcv-4hr6-54fw", "GHSA-m8fp-3f3g-j5p7", "GHSA-wx5f-576r-gpcx", "GHSA-8252-gw22-5q42",
             "GHSA-67hq-w896-f782", "GHSA-7rc6-jpf2-2wcw", "GHSA-8hwc-9vw4-p6q9", "GHSA-x4f7-wrmr-vwwj",
             "GHSA-h696-j8vf-685g", "GHSA-pwgv-w335-7m86", "GHSA-jv63-p3xp-hf58", "GHSA-wpm4-hgr2-xjwr",
             "GHSA-fpxw-qr53-pxfp", "GHSA-28j3-9x3h-556f"}
    cited = {"CVE-2026-135287", "CVE-2026-136535", "CVE-2026-49857", "CVE-2026-140425", "CVE-2026-79538",
             "CVE-2026-145600"}
    assert named == {*ISSUES, *ghsas, *cited}
    ledger = LEDGER.read_text(encoding="utf-8")
    for cve in cited:
        assert ledger.count(cve) > _ledger_section().count(cve), cve


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("0.0.18 adds the SSE server and `--port`", "0.70.0, the oldest image on GHCR",
                 "the advisory's remediation update of 2026-10-02", "PyPI stops at 0.19.0",
                 "2.0.0 to 2.1.1 bind the caller's id", "0.9.18 (3 Mar) adds it with the variable",
                 "7a3da7ac adds `checkPDFImagePageTree`, in v3.8.12 and not v3.8.11",
                 "1.81.8 lists the admin's whitelist alone", "npm's `witsy` stops at 1.40.1",
                 "a tie at 5.3 broken by the watcher's order", "the other 15 stay for the watcher to file",
                 "join its rule, on top of the 12", "1.0.104 adds `classifyIp` with the dotted-only match",
                 "1.0.127 adds the variable", "0.9.22's hook has no build-tool branch",
                 "0.9.22's session-start hook prints a fixed routing block", "1.0.163 has no boundary"):
        assert text in section, text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-10 (LABEL): 5 records filed as #1389 to #1393 and 17 the watcher has not filed, 8 pinned by "
        "new rules, 5 joined to the new context-mode rule, a MetaMCP and a SiYuan record joined to their image "
        "rules, 3 left to the advisory feed, 4 out of scope, 8 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW_RULES, METAMCP_PIN, SIYUAN_PIN, KNOWN}


_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Every section above it is dated 2026-12-10 or later: a later batch may sit above it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    above = [m.group(1) for m in _DATED.finditer(text) if m.start() < match.start()]
    assert all(day >= "2026-12-10" for day in above)
    first_older = next(m for m in _DATED.finditer(text) if m.group(1) < "2026-12-10")
    assert match.start() < first_older.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1210", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_section() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ISSUES:
        if cve in OUT_OF_SCOPE:
            assert cve in out_of_scope and cve not in shipped, cve
        else:
            assert shipped[cve][0].isoformat() == "2026-12-10" and cve not in out_of_scope, cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def test_the_changelog_lines_sit_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.2]")
    for rule_id in NEW_RULES:
        assert unreleased < text.index(rule_id) < released, rule_id
    for cve in (*OUT_OF_SCOPE, *FEED_ONLY, METAMCP, SIYUAN, *CTX_ALL):
        assert unreleased < text.index(cve) < released, cve
