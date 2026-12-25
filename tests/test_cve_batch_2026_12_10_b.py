"""2026-12-10 (b): the 15 records a dry run of the watcher with its caps lifted still held after
the 2026-12-10 section, and four n8n records NVD published later that day. The watcher has filed
none of them.

* New pin-table rules: air-sdk's MCP server (CVE-2026-147570), DBHub's quoted PRAGMA names
  (CVE-2026-147691, npm and image), brilliant-directories-mcp (CVE-2026-148510), MCP Atlassian's
  unencoded Confluence ids (CVE-2026-149066, PyPI and image) and Pydantic AI's client file URLs
  (CVE-2026-148247, three PyPI packages).
* New image rule: Archestra Platform's MCP connector OAuth requests (CVE-2026-149088).
* CVE-2026-147635 joins the SiYuan image rule with the same 3.8.12 fix, on tags from 3.8.6, and
  CVE-2026-149103 the MetaMCP image rule, on tags from 2.2.0 and `latest`.
* Left to the advisory feed: five LiteLLM records with no MCP path (CVE-2026-147677, -147678,
  -147679, -147682 and -147684) and four n8n records off its MCP surface (CVE-2026-149414 to
  -149417), which `aak update` reads from NVD.
* Out of scope: adhikasp's ingest server (CVE-2026-147481) and the Jenkins MCP Server Plugin
  (CVE-2026-148504).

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
# The records are a day old; a window this wide reaches them whenever the suite runs.
WIDE_WINDOW_HOURS = 24 * 400

INGEST, AIRSDK, SIYUAN_POOL, DBHUB, PYDANTIC = (
    "CVE-2026-147481", "CVE-2026-147570", "CVE-2026-147635", "CVE-2026-147691", "CVE-2026-148247")
JENKINS, BRILLIANT, ATLASSIAN, ARCHESTRA, METAMCP = (
    "CVE-2026-148504", "CVE-2026-148510", "CVE-2026-149066", "CVE-2026-149088", "CVE-2026-149103")
CACHE_HITS, SPEND_TAGS, BULK_PASSWORD, BEARER_KEYS, HEADER_LOGS = (
    "CVE-2026-147677", "CVE-2026-147678", "CVE-2026-147679", "CVE-2026-147682", "CVE-2026-147684")
LITELLM = (CACHE_HITS, SPEND_TAGS, BULK_PASSWORD, BEARER_KEYS, HEADER_LOGS)
N8N_V8, N8N_CHROMA, N8N_REDACTION, N8N_SOCKETS = (
    "CVE-2026-149414", "CVE-2026-149415", "CVE-2026-149416", "CVE-2026-149417")
N8N = (N8N_V8, N8N_CHROMA, N8N_REDACTION, N8N_SOCKETS)

AIRSDK_PIN = "AAK-MCP-AIRSDK-CVE-2026-147570-001"
DBHUB_PIN = "AAK-MCP-DBHUB-CVE-2026-147691-001"
BRILLIANT_PIN = "AAK-MCP-BRILLIANTDIRECTORIES-CVE-2026-148510-001"
ATLASSIAN_PIN = "AAK-MCP-ATLASSIAN-CVE-2026-149066-001"
PYDANTIC_PIN = "AAK-PYDANTICAI-CVE-2026-148247-001"
ARCHESTRA_PIN = "AAK-MCP-ARCHESTRA-CVE-2026-149088-001"
SIYUAN_PIN = "AAK-MCP-SIYUAN-CVE-2026-145600-001"
METAMCP_PIN = "AAK-MCP-METAMCP-CVE-2026-79538-001"
OLD_DBHUB_PIN = "AAK-MCP-DBHUB-CVE-2026-136441-001"
OLD_PYDANTIC_PIN = "AAK-PYDANTICAI-CVE-2026-148142-001"
HARNESS_PIN = "AAK-PYDANTICAI-HARNESS-CVE-2026-148141-001"
ATL_OLDER = ("AAK-MCP-ATLASSIAN-CVE-2026-27825-001", "AAK-MCP-ATLASSIAN-CVE-2026-27826-001",
             "AAK-MCP-ATLASSIAN-CVE-2026-73498-001", "AAK-MCP-ATLASSIAN-CVE-2026-124503-001")
TABLE_PINS = (AIRSDK_PIN, DBHUB_PIN, BRILLIANT_PIN, ATLASSIAN_PIN, PYDANTIC_PIN)
# Two records fixed by the same commit joined the mcp-atlassian rule on 2026-12-16, named from
# their own releases (tests/test_cve_batch_2026_12_16.py checks them).
ATLASSIAN_JOINED = ("CVE-2026-152929", "CVE-2026-152930")
IMAGE_PINS = (ARCHESTRA_PIN,)
NEW_RULES = (*TABLE_PINS, *IMAGE_PINS)

# Every record here was disposed before the watcher filed it.
ISSUES: dict[str, str] = {cve: "not filed" for cve in (
    INGEST, AIRSDK, SIYUAN_POOL, DBHUB, PYDANTIC, JENKINS, BRILLIANT, ATLASSIAN, ARCHESTRA, METAMCP,
    *LITELLM, *N8N)}
OUT_OF_SCOPE = (INGEST, JENKINS)
FEED_ONLY = (*LITELLM, *N8N)
RULE_OF: dict[str, str] = {
    AIRSDK: AIRSDK_PIN, DBHUB: DBHUB_PIN, BRILLIANT: BRILLIANT_PIN, ATLASSIAN: ATLASSIAN_PIN,
    PYDANTIC: PYDANTIC_PIN, ARCHESTRA: ARCHESTRA_PIN,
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


def _tag_ids(tmp_path: Path, ref: str, rule_id: str) -> list[str]:
    return [f.rule_id for f in _image(tmp_path, ref) if f.rule_id == rule_id]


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
    (INGEST, "cna@vuldb.com", "A weakness has been identified in adhikasp mcp-git-ingest 0.1.0."),
    (AIRSDK, "cna@vuldb.com", "A security vulnerability has been detected in ArcedeDev air-sdk up to 0.4.1."),
    (SIYUAN_POOL, "disclosure@vulncheck.com",
     "SiYuan before 3.8.12 contains a resource exhaustion vulnerability that allows an authenticated workspace "
     "session to exhaust the shared pool of unredeemed MCP OAuth codes."),
    (DBHUB, "disclosure@vulncheck.com",
     "Bytebase DBHub 0.22.6 through 2.1.0 contains a read-only mode bypass vulnerability in checkReadOnly()"),
    (PYDANTIC, "7cec5f2f-3032-4006-8740-31f605ffab5f",
     "A client that can submit message history to a Pydantic AI UI adapter"),
    (JENKINS, "jenkinsci-cert@googlegroups.com",
     "A missing permission check in Jenkins MCP Server Plugin 0.196.vf1b_3e3eb_005a_ and earlier"),
    (BRILLIANT, "cna@vuldb.com",
     "A vulnerability was identified in brilliantdirectories brilliant-directories-mcp up to 6.59.647."),
    (ATLASSIAN, "disclosure@vulncheck.com", "mcp-atlassian before 0.24.9 contains a path injection vulnerability"),
    (ARCHESTRA, "disclosure@vulncheck.com",
     "Archestra Platform through 1.4.48 contains a server-side request forgery vulnerability"),
    (METAMCP, "disclosure@vulncheck.com",
     "MetaMCP through 2.4.22 contains an insecure direct object reference vulnerability"),
    (CACHE_HITS, "disclosure@vulncheck.com",
     "LiteLLM from 1.83.6 before 1.108.0 contains a missing authorization vulnerability"),
    (SPEND_TAGS, "disclosure@vulncheck.com",
     "BerriAI LiteLLM from 1.40.4 before 1.108.0 contains an authorization bypass vulnerability"),
    (BULK_PASSWORD, "disclosure@vulncheck.com",
     "BerriAI LiteLLM from 1.83.0 before 1.104.0 contains a plaintext password storage vulnerability"),
    (BEARER_KEYS, "disclosure@vulncheck.com",
     "LiteLLM after 1.83.14 and before 1.84.4, 1.85.0 before 1.85.3, and 1.86.0 before 1.86.3 stores full "
     "virtual keys"),
    (HEADER_LOGS, "disclosure@vulncheck.com",
     "BerriAI LiteLLM Proxy before 1.84.0 contains a sensitive information exposure vulnerability"),
    (N8N_V8, "disclosure@vulncheck.com",
     "n8n before 2.49.2 and 3.x before 3.4.0 contains a sandbox escape vulnerability in workflow expression "
     "evaluation"),
    (N8N_CHROMA, "disclosure@vulncheck.com",
     "n8n before 2.49.0 and 3.x before 3.3.0 contains an improper authorization vulnerability in the Chroma "
     "Vector Store node"),
    (N8N_REDACTION, "disclosure@vulncheck.com",
     "n8n before 2.49.7, 2.50.x before 2.50.2, and 3.x before 3.4.1 includes the full, unredacted error object"),
    (N8N_SOCKETS, "disclosure@vulncheck.com",
     "n8n before 1.123.102, 2.49.7, 2.50.2 and 3.4.1 contains a resource exhaustion vulnerability"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


def test_the_bearer_key_record_starts_at_1_83_14_in_its_data() -> None:
    """The text says "after 1.83.14"; the CNA data, which the feed reads, starts at 1.83.14."""
    (affected,) = [a for a in _nvd(BEARER_KEYS)["cve"]["affected"] if a["source"] == "disclosure@vulncheck.com"]
    ranges = [(v["version"], v["lessThan"]) for data in affected["affectedData"] for v in data["versions"]
              if v["status"] == "affected"]
    assert ranges == [("1.83.14", "1.84.4"), ("1.85.0", "1.85.3"), ("1.86.0", "1.86.3")]


# ---- the rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(("rule_id", "cve", "severity"), [
    (AIRSDK_PIN, AIRSDK, Severity.LOW), (DBHUB_PIN, DBHUB, Severity.MEDIUM),
    (BRILLIANT_PIN, BRILLIANT, Severity.MEDIUM), (ATLASSIAN_PIN, ATLASSIAN, Severity.MEDIUM),
    (PYDANTIC_PIN, PYDANTIC, Severity.MEDIUM), (ARCHESTRA_PIN, ARCHESTRA, Severity.LOW),
])
def test_rule_metadata(rule_id: str, cve: str, severity: Severity) -> None:
    rule = RULES[rule_id]
    joined = list(ATLASSIAN_JOINED) if rule_id == ATLASSIAN_PIN else []
    assert rule.cve_references == [cve, *joined] and rule.severity is severity
    assert "<" not in rule.title and rule.limitations


def test_mcp_surfaces_and_the_one_that_is_not() -> None:
    assert RULES[PYDANTIC_PIN].owasp_mcp_references == []
    assert "Not an MCP surface." in RULES[PYDANTIC_PIN].limitations
    for rule_id in (AIRSDK_PIN, DBHUB_PIN, BRILLIANT_PIN, ATLASSIAN_PIN, ARCHESTRA_PIN):
        assert RULES[rule_id].owasp_mcp_references, rule_id


@pytest.mark.parametrize("rule_id", TABLE_PINS)
def test_pin_table_rules_end_on_the_cap_sentence(rule_id: str) -> None:
    assert RULES[rule_id].limitations.endswith(CAP_ENDING)


@pytest.mark.parametrize("rule_id", TABLE_PINS)
def test_which_pins_aak_fix_raises(rule_id: str) -> None:
    """air-sdk's floor names no npm release, so `aak fix` must not write it."""
    assert (rule_id in PIN_TABLE_FIXABLE) is (rule_id != AIRSDK_PIN)


@pytest.mark.parametrize("rule_id", IMAGE_PINS)
def test_image_rules_say_where_they_stop(rule_id: str) -> None:
    assert RULES[rule_id].limitations.startswith("Reads image references only")
    assert rule_id not in PIN_TABLE_FIXABLE


def test_the_siyuan_rule_names_the_joined_record() -> None:
    """One fix (3.8.12, 7a3da7ac), one rule: the rule keeps HIGH."""
    rule = RULES[SIYUAN_PIN]
    assert rule.cve_references == ["CVE-2026-145600", "CVE-2026-147633", SIYUAN_POOL]
    assert rule.severity is Severity.HIGH and SIYUAN_POOL in rule.description
    assert "from 3.8.6 one session fills the MCP OAuth server's shared code pool" in rule.title
    description = " ".join(rule.description.split())
    assert "arrives in v3.8.6-alpha.7 with the shared `maxPending` pool and keeps it to v3.8.11" in description
    limitations = " ".join(rule.limitations.split())
    assert "The evidence names CVE-2026-147635 from v3.8.6" in limitations
    assert "AAK-MCP-SIYUAN-CVE-2026-147635-001" not in RULES


def test_the_metamcp_rule_names_the_joined_record() -> None:
    rule = RULES[METAMCP_PIN]
    # CVE-2026-149104 joined on 2026-12-12 (tests/test_cve_batch_2026_12_12.py).
    assert rule.cve_references == ["CVE-2026-79538", "CVE-2026-79537", "CVE-2026-149102", METAMCP,
                                   "CVE-2026-149104"]
    assert rule.severity is Severity.CRITICAL and METAMCP in rule.description
    assert "other users' tool lists" in rule.title and "(no fixed release)" in rule.title
    assert "AAK-MCP-METAMCP-CVE-2026-149103-001" not in RULES


def test_no_litellm_rule_for_these_records() -> None:
    for cve in LITELLM:
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


def _pin_rows(rule_id: str) -> list[Any]:
    return [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize(("rule_id", "names", "floor", "introduced", "ecosystem", "also", "no_release"), [
    (AIRSDK_PIN, ("@arcede/air-sdk",), (0, 4, 2), (0, 4, 0), "js", (), True),
    (DBHUB_PIN, ("@bytebase/dbhub",), (2, 1, 1), (0, 22, 6), "js", (), False),
    (BRILLIANT_PIN, ("brilliant-directories-mcp",), (6, 59, 648), (6, 54, 0), "js", (), False),
    (ATLASSIAN_PIN, ("mcp-atlassian",), (0, 24, 9), None, "py", (), False),
])
def test_pin_rows(rule_id: str, names: tuple[str, ...], floor: tuple[int, ...], introduced: tuple[int, ...] | None,
                  ecosystem: str, also: tuple[Any, ...], no_release: bool) -> None:
    (row,) = _pin_rows(rule_id)
    assert (row.names, row.floor, row.introduced, row.ecosystem, row.also, row.no_release) == (
        names, floor, introduced, ecosystem, also, no_release)
    assert row.requires_version is (not no_release) and not row.requires_arg
    assert bool(row.records) is (rule_id == ATLASSIAN_PIN)


def test_the_pydantic_rule_has_a_row_per_package_family() -> None:
    rows = _pin_rows(PYDANTIC_PIN)
    assert [(r.names, r.introduced, r.floor, r.also, r.ecosystem) for r in rows] == [
        (("pydantic-ai", "pydantic-ai-slim"), (1, 106, 0), (1, 107, 12), (((2, 0, 0), (2, 80, 0)),), "py"),
        (("pydantic-ai-harness",), (0, 65, 0), (0, 80, 0), (), "py"),
    ]
    assert all(r.requires_version and not r.no_release for r in rows)


def _image_rows(rule_id: str) -> list[Any]:
    return [p for p in container_image_pins._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize(("rule_id", "image", "floor", "introduced", "floating"), [
    (DBHUB_PIN, "bytebase/dbhub", (2, 1, 1), (0, 22, 6), False),
    (ATLASSIAN_PIN, "ghcr.io/sooperset/mcp-atlassian", (0, 24, 9), None, False),
    (ARCHESTRA_PIN, "archestra/platform", (1, 4, 49), None, True),
])
def test_image_rows(rule_id: str, image: str, floor: tuple[int, ...], introduced: tuple[int, ...] | None,
                    floating: bool) -> None:
    (row,) = _image_rows(rule_id)
    joined = ATLASSIAN_JOINED if rule_id == ATLASSIAN_PIN else ()
    assert (row.image, row.floor, row.introduced, row.floating_affected, row.cves) == (
        image, floor, introduced, floating, (RULES[rule_id].cve_references[0], *joined))


def test_the_siyuan_rows_split_at_3_8_6_and_3_8_9() -> None:
    assert [(r.introduced, r.floor, r.cves) for r in _image_rows(SIYUAN_PIN)] == [
        ((3, 7, 3), (3, 8, 6), ("CVE-2026-145600",)),
        ((3, 8, 6), (3, 8, 9), ("CVE-2026-145600", SIYUAN_POOL)),
        ((3, 8, 9), (3, 8, 12), ("CVE-2026-145600", "CVE-2026-147633", SIYUAN_POOL)),
    ]


def test_the_metamcp_owner_row_names_the_joined_record() -> None:
    first, owners = _image_rows(METAMCP_PIN)
    assert METAMCP not in first.cves and first.floor == (2, 2, 0)
    assert owners.introduced == (2, 2, 0) and owners.floating_affected and owners.cves[-2] == METAMCP


# ---- the version tables ---------------------------------------------------------------------


@pytest.mark.parametrize(("version", "reported"), [
    ("0.3.1", False), ("0.4.0", True), ("0.4.1", True), ("^0.4.0", True), ("*", True), ("latest", True),
    ("^0.3.0", False), ("0.4.2", False)])
def test_air_sdk_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _package_json(tmp_path, "@arcede/air-sdk", version)
    assert _pins(root, AIRSDK_PIN) == ([AIRSDK_PIN] if reported else [])


def test_air_sdk_launches_and_names(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "npx", "-y", "@arcede/air-sdk"), AIRSDK_PIN) == [AIRSDK_PIN]
    assert _pins(_mcp(tmp_path / "b", "npx", "-y", "@arcede/air-sdk@0.3.1"), AIRSDK_PIN) == []
    # npm's unscoped `air-sdk` and PyPI's `air-sdk` (NVIDIA's) are other projects.
    assert _pins(_package_json(tmp_path / "c", "air-sdk", "0.4.1"), AIRSDK_PIN) == []
    assert _pins(_write(tmp_path / "d", "requirements.txt", "air-sdk==0.4.1\n"), AIRSDK_PIN) == []


@pytest.mark.parametrize(("version", "reported"), [
    ("0.22.5", False), ("0.22.6", True), ("2.1.0", True), ("2.1.1", False), ("2.2.0", False)])
def test_dbhub_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _package_json(tmp_path, "@bytebase/dbhub", version)
    assert _pins(root, DBHUB_PIN) == ([DBHUB_PIN] if reported else [])


def test_dbhub_launches(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "npx", "-y", "@bytebase/dbhub@2.1.0"), DBHUB_PIN) == [DBHUB_PIN]
    assert _pins(_mcp(tmp_path / "b", "npx", "-y", "@bytebase/dbhub"), DBHUB_PIN) == []


def test_below_0_22_6_the_first_word_rule_reports_dbhub(tmp_path: Path) -> None:
    """0.22.5 takes every PRAGMA on its first word: the older rule reports it, this one does not."""
    found = {f.rule_id for f in run_scan(_package_json(tmp_path, "@bytebase/dbhub", "0.22.5")).findings}
    assert OLD_DBHUB_PIN in found and DBHUB_PIN not in found


@pytest.mark.parametrize(("tag", "reported"), [
    ("0.22.5", False), ("0.22.6", True), ("2.1.0", True), ("2.1.1", False), ("2.2.0", False), ("latest", False),
    ("2.1", False)])
def test_dbhub_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    assert _tag_ids(tmp_path, f"bytebase/dbhub:{tag}", DBHUB_PIN) == ([DBHUB_PIN] if reported else [])


def test_dbhub_untagged_is_quiet(tmp_path: Path) -> None:
    assert _tag_ids(tmp_path, "bytebase/dbhub", DBHUB_PIN) == []


@pytest.mark.parametrize(("version", "reported"), [
    ("6.53.18", False), ("6.54.0", True), ("6.59.647", True), ("6.59.648", False), ("6.59.792", False)])
def test_brilliant_directories_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _package_json(tmp_path, "brilliant-directories-mcp", version)
    assert _pins(root, BRILLIANT_PIN) == ([BRILLIANT_PIN] if reported else [])


def test_brilliant_directories_launches(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "npx", "-y", "brilliant-directories-mcp@6.59.647"), BRILLIANT_PIN) == [
        BRILLIANT_PIN]
    assert _pins(_mcp(tmp_path / "b", "npx", "-y", "brilliant-directories-mcp"), BRILLIANT_PIN) == []


@pytest.mark.parametrize(("line", "reported"), [
    ("mcp-atlassian==0.1.1", True), ("mcp-atlassian==0.24.8", True), ("mcp-atlassian==0.24.9", False),
    ("mcp-atlassian==0.24.10", False), ("mcp-atlassian", False)])
def test_mcp_atlassian_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, ATLASSIAN_PIN) == ([ATLASSIAN_PIN] if reported else [])


def test_npm_mcp_atlassian_is_another_project(tmp_path: Path) -> None:
    assert _pins(_package_json(tmp_path, "mcp-atlassian", "0.1.1"), ATLASSIAN_PIN) == []


@pytest.mark.parametrize(("version", "older"), [
    ("0.1.1", ATL_OLDER[:3]), ("0.21.0", ATL_OLDER[2:4]), ("0.23.0", ATL_OLDER[3:]), ("0.24.8", ())])
def test_the_older_atlassian_rules_fire_where_the_limitations_say(tmp_path: Path, version: str,
                                                                  older: tuple[str, ...]) -> None:
    root = _write(tmp_path, "requirements.txt", f"mcp-atlassian=={version}\n")
    found = {f.rule_id for f in run_scan(root).findings}
    assert ATLASSIAN_PIN in found and found & set(ATL_OLDER) == set(older)


@pytest.mark.parametrize(("tag", "reported"), [
    ("0.8.0", True), ("0.23", True), ("0.24.8", True), ("0.24.9", False), ("0.24.10", False), ("0.24", False),
    ("latest", False)])
def test_mcp_atlassian_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    ref = f"ghcr.io/sooperset/mcp-atlassian:{tag}"
    assert _tag_ids(tmp_path, ref, ATLASSIAN_PIN) == ([ATLASSIAN_PIN] if reported else [])


@pytest.mark.parametrize(("line", "reported"), [
    ("pydantic-ai==1.105.0", False), ("pydantic-ai==1.106.0", True), ("pydantic-ai-slim==1.107.11", True),
    ("pydantic-ai-slim==1.107.12", False), ("pydantic-ai==2.0.0b1", True), ("pydantic-ai==2.0.0", True),
    ("pydantic-ai-slim[mcp]==2.79.0", True), ("pydantic-ai==2.80.0", False), ("pydantic-ai", False),
    ("pydantic-ai-harness==0.64.0", False), ("pydantic-ai-harness==0.65.0", True),
    ("pydantic-ai-harness==0.79.0", True), ("pydantic-ai-harness==0.80.0", False), ("pydantic-ai-harness", False)])
def test_pydantic_ai_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, PYDANTIC_PIN) == ([PYDANTIC_PIN] if reported else [])


def test_one_finding_per_family_in_a_file(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt",
                  "pydantic-ai==1.107.11\npydantic-ai-slim==1.107.11\npydantic-ai-harness==0.79.0\n")
    assert _pins(root, PYDANTIC_PIN) == [PYDANTIC_PIN, PYDANTIC_PIN]


@pytest.mark.parametrize(("line", "also"), [
    ("pydantic-ai==2.79.0", OLD_PYDANTIC_PIN), ("pydantic-ai-harness==0.65.0", HARNESS_PIN),
    ("pydantic-ai-harness==0.79.0", HARNESS_PIN)])
def test_the_other_pydantic_rules_fire_where_the_limitations_say(tmp_path: Path, line: str, also: str) -> None:
    found = {f.rule_id for f in mcp_cve_pins_2026_07.scan(_write(tmp_path, "requirements.txt", line + "\n"))[0]}
    assert {PYDANTIC_PIN, also} <= found


@pytest.mark.parametrize(("tag", "reported"), [
    ("0.0.2", True), ("1.3", True), ("1.4.0", True), ("1.4.48", True), ("1.4.48-slim", True), ("latest", True),
    ("1.4", False), ("1.4.49", False), ("1.5.0-rc.51", False), ("1.5.0-rc.51-slim", False)])
def test_archestra_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    ref = f"archestra/platform:{tag}"
    assert _tag_ids(tmp_path, ref, ARCHESTRA_PIN) == ([ARCHESTRA_PIN] if reported else [])


def test_archestra_untagged_is_reported(tmp_path: Path) -> None:
    assert _tag_ids(tmp_path, "archestra/platform", ARCHESTRA_PIN) == [ARCHESTRA_PIN]


@pytest.mark.parametrize(("tag", "named"), [
    ("v3.7.2", None), ("v3.7.3", False), ("v3.8.5", False), ("v3.8.6", True), ("v3.8.8", True), ("v3.8.9", True),
    ("v3.8.11", True), ("v3.8.12", None), ("v3.9.0", None)])
def test_siyuan_tags_name_the_joined_record_from_3_8_6(tmp_path: Path, tag: str, named: bool | None) -> None:
    """None: the rule is quiet. Otherwise it reports CVE-2026-145600, and names the joined record
    from 3.8.6, where the MCP OAuth server arrives."""
    found = [f for f in _image(tmp_path, f"b3log/siyuan:{tag}") if f.rule_id == SIYUAN_PIN]
    if named is None:
        assert found == []
        return
    (finding,) = found
    assert finding.severity is Severity.HIGH and "CVE-2026-145600" in finding.evidence
    assert (SIYUAN_POOL in finding.evidence) is named


@pytest.mark.parametrize(("tag", "names_it"), [
    ("2.0.6", False), ("2.1.1", False), ("2.1", False), ("2.2.0", True), ("2.2", True), ("2.4.22", True),
    ("latest", True)])
def test_metamcp_tags_name_the_joined_record_from_2_2_0(tmp_path: Path, tag: str, names_it: bool) -> None:
    (finding,) = [f for f in _image(tmp_path, f"ghcr.io/metatool-ai/metamcp:{tag}") if f.rule_id == METAMCP_PIN]
    assert "CVE-2026-79538" in finding.evidence and (METAMCP in finding.evidence) is names_it


# ---- the fixtures ---------------------------------------------------------------------------


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-147570-air-sdk", AIRSDK_PIN), ("cve-2026-147691-dbhub", DBHUB_PIN),
    ("cve-2026-148510-brilliant-directories-mcp", BRILLIANT_PIN), ("cve-2026-149066-mcp-atlassian", ATLASSIAN_PIN),
    ("cve-2026-148247-pydantic-ai", PYDANTIC_PIN), ("cve-2026-149088-archestra", ARCHESTRA_PIN)])
def test_fixtures(folder: str, rule_id: str) -> None:
    assert rule_id in {f.rule_id for f in run_scan(CVES / folder / "vulnerable").findings}
    assert rule_id not in {f.rule_id for f in run_scan(CVES / folder / "negative").findings}


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-147691-dbhub", DBHUB_PIN), ("cve-2026-149066-mcp-atlassian", ATLASSIAN_PIN)])
def test_the_package_and_the_image_both_report(folder: str, rule_id: str) -> None:
    files = {f.file_path for f in run_scan(CVES / folder / "vulnerable").findings if f.rule_id == rule_id}
    assert len(files) == 2 and "docker-compose.yml" in files


@pytest.mark.parametrize(("folder", "rule_id", "cve"), [
    ("cve-2026-147635-siyuan", SIYUAN_PIN, SIYUAN_POOL), ("cve-2026-149103-metamcp", METAMCP_PIN, METAMCP)])
def test_join_fixtures(folder: str, rule_id: str, cve: str) -> None:
    """Both cases fire the rule, for its first record; only vulnerable/ names the joined one."""
    def evidence(case: str) -> str:
        (finding,) = [f for f in run_scan(CVES / folder / case).findings if f.rule_id == rule_id]
        return finding.evidence
    assert cve in evidence("vulnerable") and cve not in evidence("negative")


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_limitation_pairs(rule_id: str) -> None:
    def fires(case: str) -> bool:
        return any(f.rule_id == rule_id for f in run_scan(LIMITS / rule_id / case, rules=[rule_id]).findings)
    assert fires("positive") and not fires("blind_spot")


# ---- the advisory feed ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (SIYUAN_POOL, [("Go", "github.com/siyuan-note/siyuan/kernel", "packageURL")]),
    (DBHUB, [("npm", "@bytebase/dbhub", "packageURL")]),
    (ATLASSIAN, [("PyPI", "mcp-atlassian", "packageURL")]),
    (PYDANTIC, [("PyPI", "pydantic-ai", "collectionURL"), ("PyPI", "pydantic-ai-harness", "collectionURL"),
                ("PyPI", "pydantic-ai-slim", "collectionURL")]),
    *((cve, [("PyPI", "litellm", "packageURL")]) for cve in LITELLM),
    *((cve, [("npm", "n8n", "packageURL")]) for cve in N8N),
    *((cve, []) for cve in (INGEST, AIRSDK, JENKINS, BRILLIANT, ARCHESTRA, METAMCP)),
])
def test_what_nvd_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
def test_the_bundled_feed_holds_none_of_them() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    held = {cve for e in [*data["entries"], *data.get("nvd", [])] for cve in [e["id"], *e.get("aliases", [])]}
    assert {cve for cve in ISSUES if cve in held} == set()


_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId>
  <artifactId>app</artifactId>
  <version>1</version>
  <dependencies>
    <dependency>
      <groupId>io.jenkins.plugins</groupId>
      <artifactId>mcp-server</artifactId>
      <version>{version}</version>
    </dependency>
  </dependencies>
</project>
"""


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize("name", ["pom.xml", "build.gradle"])
def test_the_bundled_feed_reads_the_jenkins_plugin_coordinates(tmp_path: Path, name: str) -> None:
    """The plugin's earlier GitHub records are reported on a Maven or Gradle declaration; this one,
    which OSV did not carry on 2026-12-10, is not, so 0.196.vf1b_3e3eb_005a_ is quiet."""
    def feed(version: str, folder: str) -> dict[str, Severity]:
        text = (_POM.format(version=version) if name == "pom.xml"
                else f"dependencies {{\n    implementation 'io.jenkins.plugins:mcp-server:{version}'\n}}\n")
        return _feed(run_scan(_write(tmp_path / folder, name, text), rules=[KNOWN]).findings)
    assert feed("0.177.v1b2c3d4e5f6a", "old") != {}
    assert feed("0.196.vf1b_3e3eb_005a_", "this") == {}


@pytest.mark.parametrize(("cve", "ranges"), [
    (N8N_V8, [("0", "2.49.2")]), (N8N_CHROMA, [("0", "2.49.0")]),
    (N8N_REDACTION, [("2.50.0", "2.50.2"), ("0", "2.49.7")]),
    (N8N_SOCKETS, [("0", "1.123.102"), ("2.50.0", "2.50.2"), ("2.0.0", "2.49.7")])])
def test_the_n8n_entries_leave_out_the_3_x_range(cve: str, ranges: list[tuple[str, str]]) -> None:
    """Each record's 3.x range carries no packageURL, so the feed holds the npm ranges alone."""
    (entry,) = _entries(cve)
    assert (entry["ecosystem"], entry["name"]) == ("npm", "n8n")
    assert [(r["introduced"], r["fixed"]) for r in entry["ranges"]] == ranges


_N8N_EDGES: list[tuple[str, set[str]]] = [
    ("1.123.101", set(N8N)), ("1.123.102", set(N8N) - {N8N_SOCKETS}), ("1.123.106", set(N8N) - {N8N_SOCKETS}),
    ("2.0.0", set(N8N)), ("2.48.8", set(N8N)), ("2.49.0", set(N8N) - {N8N_CHROMA}),
    ("2.49.1", set(N8N) - {N8N_CHROMA}), ("2.49.2", {N8N_REDACTION, N8N_SOCKETS}),
    ("2.49.6", {N8N_REDACTION, N8N_SOCKETS}), ("2.49.7", set()), ("2.49.9", set()),
    ("2.50.0", {N8N_REDACTION, N8N_SOCKETS}), ("2.50.1", {N8N_REDACTION, N8N_SOCKETS}), ("2.50.2", set()),
    ("2.50.9", set()), ("3.0.0", set()), ("3.4.0", set()),
]
_N8N_LEVEL = {N8N_V8: Severity.HIGH, N8N_CHROMA: Severity.HIGH, N8N_REDACTION: Severity.MEDIUM,
              N8N_SOCKETS: Severity.MEDIUM}


@pytest.mark.parametrize(("version", "named"), _N8N_EDGES)
def test_the_n8n_records_after_aak_update(tmp_path: Path, version: str, named: set[str]) -> None:
    """Each record within its npm ranges at its own level; no n8n pin names them, so the full
    scan and the feed alone agree, and no 3.x version is reported."""
    _update()
    root = _package_json(tmp_path, "n8n", version)
    full = {cve: level for cve, level in _feed(run_scan(root).findings).items() if cve in N8N}
    alone = {cve: level for cve, level in _feed(run_scan(root, rules=[KNOWN]).findings).items() if cve in N8N}
    assert full == alone == {cve: _N8N_LEVEL[cve] for cve in named}


@pytest.mark.parametrize("ref", ["n8nio/n8n:2.49.1", "docker.n8n.io/n8nio/n8n:2.48.8"])
def test_the_n8n_image_is_not_read(tmp_path: Path, ref: str) -> None:
    """The CVE-2026-149414 fix is in the image, which no rule reads."""
    _update()
    _write(tmp_path, "docker-compose.yml", f"services:\n  a:\n    image: {ref}\n")
    assert not set(_feed(run_scan(tmp_path).findings)) & set(N8N)


_LITE_EDGES: list[tuple[str, set[str]]] = [
    ("1.40.3", {HEADER_LOGS}), ("1.40.4", {SPEND_TAGS, HEADER_LOGS}), ("1.82.9", {SPEND_TAGS, HEADER_LOGS}),
    ("1.83.0", {SPEND_TAGS, BULK_PASSWORD, HEADER_LOGS}), ("1.83.5", {SPEND_TAGS, BULK_PASSWORD, HEADER_LOGS}),
    ("1.83.6", {CACHE_HITS, SPEND_TAGS, BULK_PASSWORD, HEADER_LOGS}), ("1.83.14", set(LITELLM)),
    ("1.83.15", set(LITELLM)), ("1.84.0", set(LITELLM) - {HEADER_LOGS}),
    ("1.84.3", set(LITELLM) - {HEADER_LOGS}), ("1.84.4", {CACHE_HITS, SPEND_TAGS, BULK_PASSWORD}),
    ("1.85.0", set(LITELLM) - {HEADER_LOGS}), ("1.85.2", set(LITELLM) - {HEADER_LOGS}),
    ("1.85.3", {CACHE_HITS, SPEND_TAGS, BULK_PASSWORD}), ("1.86.0", set(LITELLM) - {HEADER_LOGS}),
    ("1.86.2", set(LITELLM) - {HEADER_LOGS}), ("1.86.3", {CACHE_HITS, SPEND_TAGS, BULK_PASSWORD}),
    ("1.103.9", {CACHE_HITS, SPEND_TAGS, BULK_PASSWORD}), ("1.104.0", {CACHE_HITS, SPEND_TAGS}),
    ("1.107.9", {CACHE_HITS, SPEND_TAGS}), ("1.108.0", set()),
]


@pytest.mark.parametrize(("version", "named"), _LITE_EDGES)
def test_the_litellm_records_after_aak_update(tmp_path: Path, version: str, named: set[str]) -> None:
    """Each record at its own level within its own range (MEDIUM, LOW for the bearer-key record,
    which NVD scores 3.8), and no LiteLLM pin stands any of them down: the pins' evidence names
    other records, so the full scan and the feed alone agree."""
    _update()
    root = _write(tmp_path, "requirements.txt", f"litellm=={version}\n")
    full = {cve: level for cve, level in _feed(run_scan(root).findings).items() if cve in LITELLM}
    alone = {cve: level for cve, level in _feed(run_scan(root, rules=[KNOWN]).findings).items() if cve in LITELLM}
    assert full == alone == {cve: Severity.LOW if cve == BEARER_KEYS else Severity.MEDIUM for cve in named}


@pytest.mark.parametrize(("files", "pin", "cve"), [
    ({"package.json": json.dumps({"name": "app", "dependencies": {"@bytebase/dbhub": "2.1.0"}})}, DBHUB_PIN, DBHUB),
    ({"requirements.txt": "mcp-atlassian==0.24.8\n"}, ATLASSIAN_PIN, ATLASSIAN),
    ({"requirements.txt": "mcp-atlassian==0.1.1\n"}, ATLASSIAN_PIN, ATLASSIAN),
    ({"requirements.txt": "pydantic-ai==2.79.0\n"}, PYDANTIC_PIN, PYDANTIC),
    ({"requirements.txt": "pydantic-ai-slim==1.107.11\n"}, PYDANTIC_PIN, PYDANTIC),
    ({"requirements.txt": "pydantic-ai-harness==0.79.0\n"}, PYDANTIC_PIN, PYDANTIC)])
def test_the_feed_stands_down_on_the_pins_lines(tmp_path: Path, files: dict[str, str], pin: str, cve: str) -> None:
    _update()
    for name, text in files.items():
        _write(tmp_path, name, text)
    findings = run_scan(tmp_path).findings
    assert pin in {f.rule_id for f in findings} and cve not in _feed(findings)
    assert _feed(run_scan(tmp_path, rules=[KNOWN]).findings).get(cve) == Severity.MEDIUM


@pytest.mark.parametrize(("files", "pin", "cve"), [
    ({"package.json": json.dumps({"name": "app", "dependencies": {"@bytebase/dbhub": "0.22.5"}})}, DBHUB_PIN, DBHUB),
    ({"requirements.txt": "pydantic-ai==2.0.0b1\n"}, PYDANTIC_PIN, PYDANTIC)])
def test_where_the_feed_and_the_pin_differ(tmp_path: Path, files: dict[str, str], pin: str, cve: str) -> None:
    """0.22.5 is outside both. 2.0.0b1, before the advisory's 2.0.0b6, reads as 2.0.0 to the pin
    (its limitations say so) and is outside NVD's range."""
    _update()
    for name, text in files.items():
        _write(tmp_path, name, text)
    assert cve not in _feed(run_scan(tmp_path, rules=[KNOWN]).findings)
    assert (pin in {f.rule_id for f in run_scan(tmp_path).findings}) is (pin == PYDANTIC_PIN)


@pytest.mark.parametrize(("version", "reported"), [
    ("v0.0.0-20261120000000-0123456789ab", True), ("v3.8.12", False)])
def test_siyuan_kernel_go_module_after_aak_update(tmp_path: Path, version: str, reported: bool) -> None:
    """NVD's entry names the kernel module from 0 below 3.8.12; the Go proxy serves it only as
    pseudo-versions, which read as below it."""
    _update()
    _write(tmp_path, "go.mod", f"module example.com/app\n\ngo 1.22\n\nrequire github.com/siyuan-note/siyuan/kernel "
                               f"{version}\n")
    assert _feed(run_scan(tmp_path).findings).get(SIYUAN_POOL) == (Severity.MEDIUM if reported else None)


@pytest.mark.parametrize("files", [
    {"package.json": json.dumps({"name": "app", "dependencies": {"brilliant-directories-mcp": "6.59.647"}})},
    {"package.json": json.dumps({"name": "app", "dependencies": {"@arcede/air-sdk": "0.4.1"}})},
    {"docker-compose.yml": "services:\n  a:\n    image: archestra/platform:1.4.48\n"}])
def test_update_adds_nothing_where_nvd_names_no_package(tmp_path: Path, files: dict[str, str]) -> None:
    _update()
    for name, text in files.items():
        _write(tmp_path, name, text)
    assert not set(_feed(run_scan(tmp_path, rules=[KNOWN]).findings)) & set(ISSUES)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1210_b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the 19 saved records over a window wide
    enough to reach them. No issue is read (`owner_repo=None`): the ledger alone decides."""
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


# The 2026-12-12 section (tests/test_cve_batch_2026_12_12.py) names two of these records again,
# CVE-2026-149103 and CVE-2026-148247 (inside its rule's id), as precedent for records it joins
# or pins the same way.
_LATER_1212 = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records")


def test_without_this_section_the_watcher_would_file_all_19(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section (and the 2026-12-12 section, which names two
    of its records again) cut out, the dry run files every record."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, _LATER_1212):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


def test_the_watcher_reads_the_new_package_names() -> None:
    pinned = set(_watcher().pinned_packages())
    assert {("npm", "@arcede/air-sdk"), ("npm", "brilliant-directories-mcp"), ("npm", "@bytebase/dbhub"),
            ("PyPI", "mcp-atlassian"), ("PyPI", "pydantic-ai-harness")} <= pinned


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\(b, (?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has not "
                      r"filed")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-10 (b) section is missing"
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
        assert f"**Joins** `{METAMCP_PIN}` (CRITICAL) on image tags from 2.2.0 and `latest`" in row
    elif record == SIYUAN_POOL:
        assert f"**Joins** `{SIYUAN_PIN}` (HIGH) on image tags from 3.8.6 below 3.8.12" in row
    else:
        assert f"**New pin** `{RULE_OF[record]}` ({RULES[RULE_OF[record]].severity.name})" in row


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize(("record", "score"), [
    (N8N_V8, "7.5"), (N8N_CHROMA, "7.4"), (PYDANTIC, "5.3"), (BRILLIANT, "5.3"), (N8N_SOCKETS, "5.3"),
    (BULK_PASSWORD, "4.9"), (HEADER_LOGS, "4.9"), (SIYUAN_POOL, "4.3"), (CACHE_HITS, "4.3"), (SPEND_TAGS, "4.3"),
    (DBHUB, "4.3"), (JENKINS, "4.3"), (N8N_REDACTION, "4.3"), (ATLASSIAN, "4.2"), (BEARER_KEYS, "3.8"),
    (INGEST, "3.3"), (AIRSDK, "3.3"), (ARCHESTRA, "3.1"), (METAMCP, "3.1")])
def test_the_scores_in_the_rows(record: str, score: str) -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    assert row.startswith(f"| {record} | {score} | ")
    assert str(_nvd(record)["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"]) == score


def test_the_rows_run_by_score() -> None:
    scores = [float(line.split(" | ")[1]) for line in _ledger_section_rows()]
    assert scores == sorted(scores, reverse=True)


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {N8N_V8}, {N8N_CHROMA}, {N8N_REDACTION} and {N8N_SOCKETS} (not filed): left to the advisory feed, "
        "no floor moves",
        f"### {PYDANTIC} (not filed): new pin",
        f"### {BRILLIANT} (not filed): new pin",
        f"### {BULK_PASSWORD} (not filed): left to the advisory feed",
        f"### {HEADER_LOGS} (not filed): left to the advisory feed",
        f"### {SIYUAN_POOL} (not filed): joins a SiYuan image rule",
        f"### {CACHE_HITS} (not filed): left to the advisory feed, no floor moves",
        f"### {SPEND_TAGS} (not filed): left to the advisory feed, no floor moves",
        f"### {DBHUB} (not filed): new pin",
        f"### {JENKINS} (not filed): out of scope",
        f"### {ATLASSIAN} (not filed): new pin",
        f"### {BEARER_KEYS} (not filed): left to the advisory feed",
        f"### {INGEST} (not filed): out of scope",
        f"### {AIRSDK} (not filed): new pin",
        f"### {ARCHESTRA} (not filed): new image pin",
        f"### {METAMCP} (not filed): joins the MetaMCP image rule",
    ]


# Ids the section names besides its 19 records: the records' own GitHub advisories, and the
# records of rules and rulings it cites, each ledgered in an earlier section.
_GHSAS = {"GHSA-hhg5-78fg-8wp7", "GHSA-p377-4hwj-f3fh", "GHSA-xpf6-jpp2-mm7r", "GHSA-9ggh-mgfx-448c",
          "GHSA-2364-6whj-g7vx", "GHSA-fjxr-j47c-4x2x", "GHSA-v86x-v63q-987r", "GHSA-mpqq-3cc5-fgh2",
          "GHSA-w6f8-8qh4-h3j4", "GHSA-g45f-rmpv-24vc", "GHSA-rqx8-m8xf-23ff", "GHSA-p3cc-p7wp-f2x7"}
_CITED = {"CVE-2026-133505", "CVE-2026-148142", "CVE-2026-148141", "CVE-2026-145600", "CVE-2026-147633",
          "CVE-2026-136535", "CVE-2026-145671", "CVE-2026-136441", "CVE-2026-124503", "CVE-2026-79538",
          "CVE-2026-149102", "CVE-2026-147680", "CVE-2026-147681", "CVE-2026-72768"}


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a record held for later must not appear."""
    assert set(_IDS.findall(_ledger_section())) == {*ISSUES, *_GHSAS, *_CITED}
    ledger = LEDGER.read_text(encoding="utf-8")
    for cve in _CITED:
        assert ledger.count(cve) > _ledger_section().count(cve), cve


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("is absent from `pydantic-ai-slim` 1.107.11 and 2.79.0 and present in 1.107.12 and 2.80.0",
                 "6.53.18 has no such fetch, 6.54.0 (2026-05-21) adds it",
                 "absent at v3.8.5 and v3.8.6-alpha.6, arrives in v3.8.6-alpha.7",
                 "0.22.5 takes any statement whose first word is `pragma`",
                 "2.1.1 (672979b0, PR 564, 2026-12-08)", "SECURITY-3906", "0.202.vdb_1a_a_9cfe7b_1",
                 "0.24.9 (eb092ae5) encodes every one", "Its only tag, v0.1.1, is the fix, f57343ff",
                 "0.3.1 has no `extract_content`, 0.4.0 adds it", "27e5b5cd (PR 9350, 2026-10-21), in 1.4.0",
                 "ec54ade7 adds the owner check and is in no tag", "admits no release",
                 "n8n@2.49.2 adds 733775ae, which builds the `n8nio/n8n` image on a patched Node 26",
                 "requires one through `getRequiredApiKey` at n8n@2.49.0",
                 "n8n@2.49.7 (92314ea0) and n8n@2.50.2 (77d8d0b6)",
                 "n8n@1.123.102 (0e2239ac), 2.49.7 and 2.50.2 add `rejectUnknownWebSocketPaths`"):
        assert text in section, text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-10 (LABEL): 19 records the watcher has not filed, 6 pinned by new rules, a SiYuan and a "
        "MetaMCP record joined to their image rules, 9 left to the advisory feed, 2 out of scope, 6 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW_RULES, METAMCP_PIN, SIYUAN_PIN, KNOWN}


_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Above the 2026-12-10 section; any section above it is dated 2026-12-10 or later."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    above = [m.group(1) for m in _DATED.finditer(text) if m.start() < match.start()]
    assert all(day >= "2026-12-10" for day in above)
    batch_a = re.search(r"\n## 2026-12-10 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1389", text)
    assert batch_a and match.start() < batch_a.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1210_b", REPO / "scripts" / "cve_latency.py")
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
    for cve in ISSUES:
        assert unreleased < text.index(cve) < released, cve
