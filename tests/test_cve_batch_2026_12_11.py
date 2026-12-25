"""2026-12-11: issues 1404 to 1406 and the records the 7 to 11 Dec work orders name that no
section had disposed, with one vLLM record the vLLM measurement turned up after `aak update`.

* New pin-table rules: FrontMCP's transparent-mode JWT checks (CVE-2026-67532, issue 1404),
  bb-browser's unprotected hub clip (CVE-2026-145360, no fixed release), ag-ui-adk's unguarded
  state route (CVE-2026-145258) and open-multi-agent's linked workspace root (CVE-2026-145356).
* New image rules: AIO Sandbox's gateway key bypass (CVE-2026-147579, no fixed release) and
  PasteGuard's wildcard CORS (CVE-2026-86998).
* Left to the advisory feed: 13 records OSV or NVD carry under a package (Braintrust, three
  CircleCI MCP Server records, EverOS, Ray, JSONPath Plus, Open WebUI, Local Operator,
  `@platformatic/mcp`, a second vLLM record, gptme), two model-runtime records the bundled feed
  already reports (`transformers serve` ignoring `force_model`, CVE-2026-145808, and vLLM's
  unvalidated `/v1/systemone` chat templates, CVE-2026-145037), and eight DB-GPT records the
  launch rows report on its images.
* Reported by nothing yet: nine records whose package no rule or feed names, each with a
  follow-up in the ledger.
* Out of scope: 14 records (six Visual Studio Code, pgAdmin 4, F5, CodexBar, ARTEX, two Internet
  of Agents, CyberStrikeAI, Metorial).

NVD's API records are saved unedited under tests/fixtures/nvd_cna, and OSV's records of the
packaged advisories under tests/fixtures/osv, as the APIs returned them on 2026-12-11. A test
that needs the feed `aak update` writes builds it from those records through the same
`Collector`. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
OSV = HERE / "fixtures" / "osv"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
LAUNCH = "AAK-KNOWN-VULN-002"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
# The records are days old; a window this wide reaches them whenever the suite runs.
WIDE_WINDOW_HOURS = 24 * 400

# ---- the records ----------------------------------------------------------------------------

FRONTMCP, BBBROWSER, AGUIADK, OMA = "CVE-2026-67532", "CVE-2026-145360", "CVE-2026-145258", "CVE-2026-145356"
TRANSFORMERS, VLLM, AIO, PASTEGUARD = "CVE-2026-145808", "CVE-2026-145037", "CVE-2026-147579", "CVE-2026-86998"
BRAINTRUST_JS, BRAINTRUST_PY = "CVE-2026-85273", "CVE-2026-85276"
CIRCLE_HINT, CIRCLE_REBIND, CIRCLE_SHELL, CIRCLE_PATHS, CIRCLE_REMOTE = (
    "CVE-2026-95854", "CVE-2026-95855", "CVE-2026-95856", "CVE-2026-95857", "CVE-2026-95858")
EVEROS, RAY, JSONPATH, OPENWEBUI = "CVE-2026-115875", "CVE-2026-126195", "CVE-2026-135499", "CVE-2026-140117"
LOCALOP, PLATFORMATIC, VLLM_VIDEO, GPTME = "CVE-2026-146405", "CVE-2026-149207", "CVE-2026-149677", "CVE-2026-149833"
DBGPT_SQL, DBGPT_TASKS, DBGPT_SPACE, DBGPT_DBLIST = (
    "CVE-2026-145867", "CVE-2026-146692", "CVE-2026-145864", "CVE-2026-145866")
DBGPT_EVAL, DBGPT_FEEDBACK, DBGPT_PG, DBGPT_PARAMS = (
    "CVE-2026-146689", "CVE-2026-146690", "CVE-2026-146691", "CVE-2026-145865")
DBGPT = (DBGPT_SQL, DBGPT_TASKS, DBGPT_SPACE, DBGPT_DBLIST, DBGPT_EVAL, DBGPT_FEEDBACK, DBGPT_PG, DBGPT_PARAMS)
COPILOT, FASTCRW, OPENAGENT = "CVE-2026-132567", "CVE-2026-87007", "CVE-2026-145833"
WEKNORA_READER, WEKNORA_SQL = "CVE-2026-144607", "CVE-2026-145812"
MC_AGENTS, MC_NODES = "CVE-2026-145604", "CVE-2026-149971"
VSCODE = ("CVE-2026-122789", "CVE-2026-139929", "CVE-2026-139930", "CVE-2026-139931", "CVE-2026-139932",
          "CVE-2026-145694")
ARTEX, F5, CODEXBAR, PGADMIN = "CVE-2026-145659", "CVE-2026-144435", "CVE-2026-146656", "CVE-2026-145787"
IOA_TASKS, IOA_GOAL, CYBERSTRIKE, METORIAL = "CVE-2026-144744", "CVE-2026-144745", "CVE-2026-144910", "CVE-2026-145357"

FRONTMCP_PIN = "AAK-MCP-FRONTMCP-CVE-2026-67532-001"
BBBROWSER_PIN = "AAK-BBBROWSER-CVE-2026-145360-001"
AGUIADK_PIN = "AAK-AGUIADK-CVE-2026-145258-001"
OMA_PIN = "AAK-OPENMULTIAGENT-CVE-2026-145356-001"
AIO_PIN = "AAK-AIOSANDBOX-CVE-2026-147579-001"
PASTEGUARD_PIN = "AAK-PASTEGUARD-CVE-2026-86998-001"
OLD_FRONTMCP_PIN = "AAK-MCP-FRONTMCP-CVE-2026-67531-001"
DBGPT_APP_PIN = "AAK-DBGPT-CVE-2026-137681-001"
TABLE_PINS = (FRONTMCP_PIN, BBBROWSER_PIN, AGUIADK_PIN, OMA_PIN)
IMAGE_PINS = (AIO_PIN, PASTEGUARD_PIN)
NEW_RULES = (*TABLE_PINS, *IMAGE_PINS)
RULE_OF: dict[str, str] = {
    FRONTMCP: FRONTMCP_PIN, BBBROWSER: BBBROWSER_PIN, AGUIADK: AGUIADK_PIN, OMA: OMA_PIN,
    AIO: AIO_PIN, PASTEGUARD: PASTEGUARD_PIN,
}

# The five CircleCI MCP Server records name only the repository; the reviewed row in
# data/cna_package_map.json maps them to npm `@circleci/mcp-server-circleci`.
CIRCLE = (CIRCLE_HINT, CIRCLE_REBIND, CIRCLE_SHELL, CIRCLE_PATHS, CIRCLE_REMOTE)
FEED_ONLY = (BRAINTRUST_JS, BRAINTRUST_PY, *CIRCLE, EVEROS, RAY, JSONPATH, OPENWEBUI, LOCALOP, PLATFORMATIC,
             VLLM_VIDEO, GPTME)
# The bundled feed reports both from NVD's entries; no pin names `transformers` or `vllm`.
MODEL_RUNTIMES = (TRANSFORMERS, VLLM)
NOT_REPORTED = (COPILOT, FASTCRW, OPENAGENT, WEKNORA_READER, WEKNORA_SQL, MC_AGENTS, MC_NODES)
OUT_OF_SCOPE = (*VSCODE, ARTEX, F5, CODEXBAR, PGADMIN, IOA_TASKS, IOA_GOAL, CYBERSTRIKE, METORIAL)
ISSUES: dict[str, str] = {cve: "not filed" for cve in (*RULE_OF, *FEED_ONLY, *MODEL_RUNTIMES, *DBGPT, *NOT_REPORTED,
                                                         *OUT_OF_SCOPE)}
ISSUES.update({FRONTMCP: "#1404", BRAINTRUST_JS: "#1405", PGADMIN: "#1406"})

# OSV's records of the packaged GitHub advisories the feed-only rows rest on.
OSV_RECORDS = ("GHSA-h8xp-g5cq-35xw", "GHSA-xwg7-7579-vg67", "GHSA-8xjg-jpfh-5257", "GHSA-jwj7-74jh-p5c4",
               "GHSA-m9x7-h9px-p447", "GHSA-grm3-hcqf-hm28", "GHSA-3pfc-79r8-p8r7", "GHSA-vmv4-587g-282m",
               "PYSEC-2026-4010")


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "app", "dependencies": {name: version}}))


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", f"{line}\n")


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}))


def _compose(root: Path, *refs: str) -> Path:
    services = "".join(f"  s{i}:\n    image: {ref}\n" for i, ref in enumerate(refs))
    return _write(root, "docker-compose.yml", f"services:\n{services}")


def _pins(root: Path, rule_id: str) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == rule_id]


def _images(root: Path, rule_id: str) -> list[Finding]:
    return [f for f in container_image_pins.scan(root)[0] if f.rule_id == rule_id]


def _tag_ids(tmp_path: Path, ref: str, rule_id: str) -> list[str]:
    return [f.rule_id for f in _images(_compose(tmp_path, ref), rule_id)]


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading these NVD records and OSV's
    records of the packaged advisories, each handed to the collector once per registry it names."""
    collector = advisory_feed.Collector()
    for ident in OSV_RECORDS:
        record = _osv(ident)
        for ecosystem in sorted({a["package"]["ecosystem"] for a in record["affected"]}):
            collector.add(ecosystem, record)
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    collector.write(now=NOW)


def _feed(findings: list[Finding], rule_id: str = KNOWN) -> dict[str, Severity]:
    """The batch's records the feed rules name, at the severity they report them."""
    return {cve: level for f in findings if f.rule_id == rule_id
            for text, level in advisories(f) for cve in evidence_cves(text) if cve in ISSUES}


def _ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (FRONTMCP, "security-advisories@github.com",
     "FrontMCP is a TypeScript-first framework for the Model Context Protocol. Prior to 1.5.4,"),
    (BBBROWSER, "disclosure@vulncheck.com", "bb-browser 0.12.0 through 0.14.2 contains a missing authentication"),
    (AGUIADK, "disclosure@vulncheck.com", "ag-ui-adk 0.8.0 before 0.14.0 contains a missing authentication"),
    (OMA, "disclosure@vulncheck.com", "open-multi-agent 1.5.0 before 1.27.0 contains a sandbox escape"),
    (TRANSFORMERS, "disclosure@vulncheck.com",
     "Hugging Face Transformers before 5.25.0 fails to enforce the force_model pin"),
    (VLLM, "disclosure@vulncheck.com", "vLLM from 0.32.0rc0 before 0.34.0 contains a protection mechanism bypass"),
    (AIO, "disclosure@vulncheck.com", "AIO Sandbox through 1.11.0 contains an authentication bypass"),
    (PASTEGUARD, "security-advisories@github.com", "PasteGuard is a privacy proxy that masks personal data"),
    (BRAINTRUST_JS, "security-advisories@github.com", "Braintrust is a JavaScript tracing and evaluation library."),
    (PGADMIN, "f86ef6dc-4d3a-42ad-8f28-e6d5547a5007", "In server mode pgAdmin 4 lets a user point"),
    (VLLM_VIDEO, "disclosure@vulncheck.com", "vLLM 0.25.0 before 0.35.0 contains a resource limit bypass"),
    (CIRCLE_PATHS, "security-advisories@github.com", "CircleCI MCP Server enables MCP-compatible clients"),
    (CIRCLE_REMOTE, "security-advisories@github.com", "CircleCI MCP Server enables MCP-compatible clients"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve


@pytest.mark.parametrize("ident", OSV_RECORDS)
def test_the_saved_osv_records_are_osv_s_unedited(ident: str) -> None:
    record = _osv(ident)
    assert record["id"] == ident and record["modified"].startswith("2026-12-")
    assert {*record.get("aliases", [])} & set(FEED_ONLY)


# ---- the rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(("rule_id", "cve", "severity"), [
    (FRONTMCP_PIN, FRONTMCP, Severity.HIGH), (BBBROWSER_PIN, BBBROWSER, Severity.HIGH),
    (AGUIADK_PIN, AGUIADK, Severity.MEDIUM), (OMA_PIN, OMA, Severity.MEDIUM),
    (AIO_PIN, AIO, Severity.CRITICAL), (PASTEGUARD_PIN, PASTEGUARD, Severity.HIGH),
])
def test_rule_metadata(rule_id: str, cve: str, severity: Severity) -> None:
    rule = RULES[rule_id]
    assert rule.cve_references == [cve] and rule.severity is severity
    assert "<" not in rule.title and rule.limitations


def test_mcp_surfaces_and_the_ones_that_are_not() -> None:
    for rule_id in (FRONTMCP_PIN, AIO_PIN):
        assert RULES[rule_id].owasp_mcp_references, rule_id
        assert "Not an MCP surface." not in RULES[rule_id].limitations
    for rule_id in (BBBROWSER_PIN, AGUIADK_PIN, OMA_PIN, PASTEGUARD_PIN):
        assert RULES[rule_id].owasp_mcp_references == [], rule_id
        assert "Not an MCP surface" in RULES[rule_id].limitations, rule_id


@pytest.mark.parametrize("rule_id", TABLE_PINS)
def test_pin_table_rules_end_on_the_cap_sentence(rule_id: str) -> None:
    assert RULES[rule_id].limitations.endswith(CAP_ENDING)


@pytest.mark.parametrize("rule_id", TABLE_PINS)
def test_which_pins_aak_fix_raises(rule_id: str) -> None:
    """bb-browser's floor names no npm release, so `aak fix` must not write it."""
    assert (rule_id in PIN_TABLE_FIXABLE) is (rule_id != BBBROWSER_PIN)


@pytest.mark.parametrize("rule_id", IMAGE_PINS)
def test_image_rules_say_where_they_stop(rule_id: str) -> None:
    assert RULES[rule_id].limitations.startswith("Reads image references only")
    assert rule_id not in PIN_TABLE_FIXABLE


def test_no_rule_for_the_records_left_to_the_feed_or_unreported() -> None:
    for cve in (*FEED_ONLY, *MODEL_RUNTIMES, *DBGPT, *NOT_REPORTED, *OUT_OF_SCOPE):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


def _pin_rows(rule_id: str) -> list[Any]:
    return [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize(("rule_id", "names", "floor", "introduced", "ecosystem", "no_release"), [
    (FRONTMCP_PIN, ("@frontmcp/auth", "@frontmcp/sdk"), (1, 5, 4), None, "js", False),
    (BBBROWSER_PIN, ("bb-browser",), (0, 14, 3), (0, 12, 0), "js", True),
    (AGUIADK_PIN, ("ag-ui-adk",), (0, 14, 0), (0, 8, 0), "py", False),
    (OMA_PIN, ("@open-multi-agent/core",), (1, 27, 0), (1, 5, 0), "js", False),
])
def test_pin_rows(rule_id: str, names: tuple[str, ...], floor: tuple[int, ...], introduced: tuple[int, ...] | None,
                  ecosystem: str, no_release: bool) -> None:
    (row,) = _pin_rows(rule_id)
    assert (row.names, row.floor, row.introduced, row.ecosystem, row.also, row.no_release) == (
        names, floor, introduced, ecosystem, (), no_release)
    assert row.requires_version is (not no_release) and not row.requires_arg and not row.records


def _image_rows(rule_id: str) -> list[Any]:
    return [p for p in container_image_pins._PINS if p.rule_id == rule_id]


def test_image_rows() -> None:
    assert [(r.image, r.floor, r.introduced, r.floating_affected, r.cves) for r in _image_rows(AIO_PIN)] == [
        ("ghcr.io/agent-infra/sandbox", (1, 11, 1), None, True, (AIO,)),
        ("enterprise-public-cn-beijing.cr.volces.com/vefaas-public/all-in-one-sandbox", (1, 11, 1), None, True,
         (AIO,)),
    ]
    assert [(r.image, r.floor, r.introduced, r.floating_affected, r.cves) for r in _image_rows(PASTEGUARD_PIN)] == [
        ("ghcr.io/sgasser/pasteguard", (0, 9, 2), None, False, (PASTEGUARD,))]


# ---- the version tables ---------------------------------------------------------------------


@pytest.mark.parametrize(("name", "version", "reported"), [
    ("@frontmcp/auth", "0.8.0", True), ("@frontmcp/auth", "1.0.0", True), ("@frontmcp/auth", "1.5.3", True),
    ("@frontmcp/auth", "1.5.4", False), ("@frontmcp/auth", "1.15.4", False), ("@frontmcp/auth", "^1.5.0", True),
    ("@frontmcp/auth", "latest", False), ("@frontmcp/sdk", "1.5.3", True), ("@frontmcp/sdk", "1.5.4", False),
    ("frontmcp", "1.5.3", False)])
def test_frontmcp_versions(tmp_path: Path, name: str, version: str, reported: bool) -> None:
    assert _pins(_package_json(tmp_path, name, version), FRONTMCP_PIN) == ([FRONTMCP_PIN] if reported else [])


def test_one_finding_for_both_frontmcp_packages(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", json.dumps({"name": "app", "dependencies": {
        "@frontmcp/auth": "1.5.3", "@frontmcp/sdk": "1.5.3"}}))
    assert _pins(tmp_path, FRONTMCP_PIN) == [FRONTMCP_PIN]


def test_the_cli_keeps_its_own_rule(tmp_path: Path) -> None:
    """`frontmcp` depends on neither package; the 1.5.7 rule reports it for other flaws."""
    found = _ids(run_scan(_package_json(tmp_path, "frontmcp", "1.5.3")).findings)
    assert OLD_FRONTMCP_PIN in found and FRONTMCP_PIN not in found


@pytest.mark.parametrize(("version", "reported"), [
    ("0.11.6", False), ("^0.11.0", False), ("0.12.0", True), ("0.14.2", True), ("^0.12.0", True), ("latest", True),
    ("*", True)])
def test_bb_browser_versions(tmp_path: Path, version: str, reported: bool) -> None:
    assert _pins(_package_json(tmp_path, "bb-browser", version), BBBROWSER_PIN) == (
        [BBBROWSER_PIN] if reported else [])


def test_bb_browser_launches(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "npx", "-y", "bb-browser"), BBBROWSER_PIN) == [BBBROWSER_PIN]
    assert _pins(_mcp(tmp_path / "b", "npx", "-y", "bb-browser@0.14.2"), BBBROWSER_PIN) == [BBBROWSER_PIN]
    assert _pins(_mcp(tmp_path / "c", "npx", "-y", "bb-browser@0.11.6"), BBBROWSER_PIN) == []


@pytest.mark.parametrize(("line", "reported"), [
    ("ag-ui-adk==0.7.0", False), ("ag-ui-adk==0.8.0", True), ("ag-ui-adk==0.13.0", True),
    ("ag-ui-adk==0.14.0", False), ("ag-ui-adk==0.15.1", False), ("ag-ui-adk", False)])
def test_ag_ui_adk_versions(tmp_path: Path, line: str, reported: bool) -> None:
    assert _pins(_requirements(tmp_path, line), AGUIADK_PIN) == ([AGUIADK_PIN] if reported else [])


@pytest.mark.parametrize(("version", "reported"), [
    ("1.4.0", False), ("1.5.0", True), ("1.26.0", True), ("^1.26.0", True), ("1.27.0", False), ("latest", False)])
def test_open_multi_agent_versions(tmp_path: Path, version: str, reported: bool) -> None:
    assert _pins(_package_json(tmp_path, "@open-multi-agent/core", version), OMA_PIN) == (
        [OMA_PIN] if reported else [])


_GHCR_AIO = "ghcr.io/agent-infra/sandbox"
_VOLCES_AIO = "enterprise-public-cn-beijing.cr.volces.com/vefaas-public/all-in-one-sandbox"


@pytest.mark.parametrize(("ref", "reported"), [
    (f"{_GHCR_AIO}:1.0.0.152", True), (f"{_GHCR_AIO}:1.11.0", True), (f"{_GHCR_AIO}:latest", True),
    (_GHCR_AIO, True), (f"{_GHCR_AIO}:v1", False), (f"{_VOLCES_AIO}:1.11.0", True), (f"{_VOLCES_AIO}:latest", True),
    ("docker.io/agent-infra/sandbox:1.11.0", False)])
def test_aio_sandbox_tags(tmp_path: Path, ref: str, reported: bool) -> None:
    assert _tag_ids(tmp_path, ref, AIO_PIN) == ([AIO_PIN] if reported else [])


def test_aio_sandbox_one_finding_per_image_and_file(tmp_path: Path) -> None:
    """Two GHCR references give one finding, on the first; the mirror gets its own."""
    _compose(tmp_path, f"{_GHCR_AIO}:latest", f"{_GHCR_AIO}:1.11.0", f"{_VOLCES_AIO}:1.11.0")
    assert sorted(f.line_number for f in _images(tmp_path, AIO_PIN)) == [3, 7]


@pytest.mark.parametrize(("tag", "reported"), [
    ("0.1.0", True), ("0.4.2-en", True), ("0.4.2-eu", True), ("0.9.1", True), ("0.9.2", False), ("0.11.0", False),
    ("en", False), ("eu", False), ("latest", False)])
def test_pasteguard_tags(tmp_path: Path, tag: str, reported: bool) -> None:
    ref = f"ghcr.io/sgasser/pasteguard:{tag}"
    assert _tag_ids(tmp_path, ref, PASTEGUARD_PIN) == ([PASTEGUARD_PIN] if reported else [])


def test_pasteguard_untagged_and_mirror_are_quiet(tmp_path: Path) -> None:
    assert _tag_ids(tmp_path / "a", "ghcr.io/sgasser/pasteguard", PASTEGUARD_PIN) == []
    assert _tag_ids(tmp_path / "b", "docker.io/sgasser/pasteguard:0.9.1", PASTEGUARD_PIN) == []


# ---- the fixtures ---------------------------------------------------------------------------


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-67532-frontmcp", FRONTMCP_PIN), ("cve-2026-145360-bb-browser", BBBROWSER_PIN),
    ("cve-2026-145258-ag-ui-adk", AGUIADK_PIN), ("cve-2026-145356-open-multi-agent", OMA_PIN),
    ("cve-2026-86998-pasteguard", PASTEGUARD_PIN)])
def test_fixtures(folder: str, rule_id: str) -> None:
    """bb-browser's negative is a near miss below 0.12.0, as no release is fixed."""
    assert rule_id in _ids(run_scan(CVES / folder / "vulnerable").findings)
    assert rule_id not in _ids(run_scan(CVES / folder / "negative").findings)


def test_the_aio_sandbox_fixture() -> None:
    """No release is fixed and every tag up to the newest is affected, so there is no negative."""
    folder = CVES / "cve-2026-147579-aio-sandbox"
    assert AIO_PIN in _ids(run_scan(folder / "vulnerable").findings)
    assert not (folder / "negative").exists()


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_limitation_pairs(rule_id: str) -> None:
    def fires(case: str) -> bool:
        return any(f.rule_id == rule_id for f in run_scan(LIMITS / rule_id / case, rules=[rule_id]).findings)
    assert fires("positive") and not fires("blind_spot")


# ---- the advisory feed ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (BBBROWSER, [("npm", "bb-browser", "packageURL")]),
    (AGUIADK, [("PyPI", "ag-ui-adk", "packageURL")]),
    (OMA, [("npm", "@open-multi-agent/core", "packageURL")]),
    (TRANSFORMERS, [("PyPI", "transformers", "packageURL")]),
    (VLLM, [("PyPI", "vllm", "packageURL")]),
    (VLLM_VIDEO, [("PyPI", "vllm", "packageURL")]),
    (JSONPATH, [("npm", "jsonpath-plus", "packageURL")]),
    (PLATFORMATIC, [("npm", "@platformatic/mcp", "packageURL")]),
    (GPTME, [("PyPI", "gptme", "packageURL")]),
    *((cve, [("npm", "@circleci/mcp-server-circleci", "map")]) for cve in CIRCLE),
    *((cve, []) for cve in (FRONTMCP, AIO, PASTEGUARD, BRAINTRUST_JS, BRAINTRUST_PY, EVEROS, RAY, OPENWEBUI,
                            LOCALOP, *DBGPT, *NOT_REPORTED, *OUT_OF_SCOPE)),
])
def test_what_nvd_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.parametrize("cve", DBGPT)
def test_the_db_gpt_records_become_launch_rows_for_both_images(cve: str) -> None:
    (entry,) = _entries(cve)
    assert (entry["ecosystem"], entry["name"]) == ("launch", "eosphoros-ai/DB-GPT")
    assert entry["match"]["images"] == ["eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"]
    assert entry["versions"] == (["0.8.2"] if cve == DBGPT_FEEDBACK else
                                 ["0.8.0", "0.8.1", "0.8.2"] if cve in (DBGPT_SQL, DBGPT_TASKS) else
                                 ["0.8.0", "0.8.1", "0.8.2", "0.8.3"])


_DBGPT_LEVEL = {cve: Severity.HIGH if cve in (DBGPT_SQL, DBGPT_TASKS) else Severity.MEDIUM for cve in DBGPT}
_DBGPT_AT_083 = (DBGPT_SPACE, DBGPT_DBLIST, DBGPT_EVAL, DBGPT_PG, DBGPT_PARAMS)


@pytest.mark.parametrize(("ref", "named"), [
    ("eosphorosai/dbgpt-openai:v0.8.2", DBGPT), ("eosphorosai/dbgpt:v0.8.2", DBGPT),
    ("eosphorosai/dbgpt-openai:v0.8.3", _DBGPT_AT_083)])
def test_the_db_gpt_records_after_aak_update(tmp_path: Path, ref: str, named: tuple[str, ...]) -> None:
    _update()
    findings = run_scan(_compose(tmp_path, ref)).findings
    assert _feed(findings, LAUNCH) == {cve: _DBGPT_LEVEL[cve] for cve in named}


def test_the_db_gpt_records_are_not_on_pypi(tmp_path: Path) -> None:
    _update()
    findings = run_scan(_requirements(tmp_path, "dbgpt-app==0.8.2")).findings
    assert DBGPT_APP_PIN in _ids(findings)
    assert not set(_feed(findings)) & set(DBGPT) and not set(_feed(findings, LAUNCH)) & set(DBGPT)


_FEED_CASES: list[tuple[str, str, str, dict[str, Severity]]] = [
    ("package.json", "braintrust", "3.23.0", {BRAINTRUST_JS: Severity.HIGH}),
    ("package.json", "braintrust", "3.23.1", {}),
    ("requirements.txt", "braintrust", "0.27.0", {BRAINTRUST_PY: Severity.HIGH}),
    ("requirements.txt", "braintrust", "0.28.0", {}),
    *(("package.json", "@circleci/mcp-server-circleci", version, named) for version, named in (
        ("0.16.0", {CIRCLE_HINT: Severity.MEDIUM, CIRCLE_REBIND: Severity.CRITICAL, CIRCLE_SHELL: Severity.CRITICAL,
                    CIRCLE_PATHS: Severity.HIGH}),
        ("0.16.1", {CIRCLE_HINT: Severity.MEDIUM, CIRCLE_REBIND: Severity.CRITICAL, CIRCLE_PATHS: Severity.HIGH,
                    CIRCLE_REMOTE: Severity.CRITICAL}),
        ("0.17.0", {CIRCLE_HINT: Severity.MEDIUM, CIRCLE_PATHS: Severity.HIGH, CIRCLE_REMOTE: Severity.CRITICAL}),
        ("0.18.0", {CIRCLE_PATHS: Severity.HIGH, CIRCLE_REMOTE: Severity.CRITICAL}),
        ("0.19.0", {CIRCLE_PATHS: Severity.HIGH, CIRCLE_REMOTE: Severity.CRITICAL}),
        ("0.19.1", {CIRCLE_REMOTE: Severity.CRITICAL}),
        ("0.19.2", {}))),
    ("requirements.txt", "everos", "1.1.3", {EVEROS: Severity.HIGH}),
    ("requirements.txt", "everos", "1.2.0", {EVEROS: Severity.HIGH}),
    ("requirements.txt", "everos", "1.1.4", {}),
    ("requirements.txt", "everos", "1.2.1", {}),
    ("requirements.txt", "ray", "2.56.0", {RAY: Severity.HIGH}),
    ("requirements.txt", "ray", "2.57.0", {}),
    ("package.json", "jsonpath-plus", "11.0.0", {JSONPATH: Severity.CRITICAL}),
    ("package.json", "jsonpath-plus", "11.0.1", {}),
    ("requirements.txt", "open-webui", "0.11.0", {OPENWEBUI: Severity.MEDIUM}),
    ("requirements.txt", "open-webui", "0.12.0", {}),
    ("requirements.txt", "local-operator", "0.47.4", {LOCALOP: Severity.HIGH}),
    ("requirements.txt", "local-operator", "0.47.5", {}),
    ("package.json", "@platformatic/mcp", "2.5.2", {PLATFORMATIC: Severity.HIGH}),
    ("package.json", "@platformatic/mcp", "2.5.3", {}),
    ("requirements.txt", "gptme", "0.38.0", {GPTME: Severity.HIGH}),
    ("requirements.txt", "gptme", "0.39.0", {}),
]


def _declare(root: Path, kind: str, name: str, version: str) -> Path:
    if kind == "package.json":
        return _package_json(root, name, version)
    return _requirements(root, f"{name}=={version}")


@pytest.mark.parametrize(("kind", "name", "version", "named"), _FEED_CASES)
def test_the_feed_only_records_after_aak_update(tmp_path: Path, kind: str, name: str, version: str,
                                                named: dict[str, Severity]) -> None:
    """No pin names them, so the full scan and the feed alone agree."""
    _update()
    root = _declare(tmp_path, kind, name, version)
    assert _feed(run_scan(root).findings) == _feed(run_scan(root, rules=[KNOWN]).findings) == named


@pytest.mark.parametrize(("kind", "name", "version"), [
    ("package.json", "braintrust", "3.23.0"), ("requirements.txt", "braintrust", "0.27.0"),
    ("requirements.txt", "everos", "1.1.3"),
    ("requirements.txt", "ray", "2.56.0"), ("requirements.txt", "open-webui", "0.11.0"),
    ("requirements.txt", "local-operator", "0.47.4")])
def test_nvd_alone_adds_nothing_for_the_osv_records(tmp_path: Path, kind: str, name: str, version: str) -> None:
    """Their NVD records name only repositories: OSV's packaged advisories are what reports them."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    collector.write(now=NOW)
    assert _feed(run_scan(_declare(tmp_path, kind, name, version), rules=[KNOWN]).findings) == {}


@pytest.mark.parametrize(("version", "named"), [
    ("0.16.0", {CIRCLE_HINT, CIRCLE_REBIND, CIRCLE_SHELL, CIRCLE_PATHS}),
    ("0.19.0", {CIRCLE_PATHS, CIRCLE_REMOTE}), ("0.19.1", {CIRCLE_REMOTE}), ("0.19.2", set())])
def test_nvd_alone_reports_circleci_s_records_through_the_map_row(tmp_path: Path, version: str,
                                                                    named: set[str]) -> None:
    """On 2026-12-11 OSV held no npm record of CVE-2026-95857 or CVE-2026-95858, only CVE records
    with a git range: NVD's records, mapped by the reviewed row, report those two alone. (OSV
    published GHSA-4pxc-9x5p-39fc and GHSA-xv5j-cwgj-22r4 late that day; test_cve_batch_2026_12_12_b
    reads them.)"""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    collector.write(now=NOW)
    root = _package_json(tmp_path, "@circleci/mcp-server-circleci", version)
    assert set(_feed(run_scan(root, rules=[KNOWN]).findings)) == named


def test_osv_s_packaged_advisories_are_circleci_s_first_three() -> None:
    packaged = {cve for ident in OSV_RECORDS for cve in _osv(ident).get("aliases", [])
                if any(a["package"]["name"] == "@circleci/mcp-server-circleci" for a in _osv(ident)["affected"])}
    assert packaged == {CIRCLE_HINT, CIRCLE_REBIND, CIRCLE_SHELL}


@pytest.mark.parametrize(("name", "version", "named"), [
    ("transformers", "4.57.6", {TRANSFORMERS: Severity.HIGH}), ("transformers", "5.4.0", {TRANSFORMERS: Severity.HIGH}),
    ("transformers", "5.24.1", {TRANSFORMERS: Severity.HIGH}), ("transformers", "5.25.0", {}),
    ("vllm", "0.31.0", {VLLM_VIDEO: Severity.MEDIUM}),
    ("vllm", "0.32.0rc1", {VLLM: Severity.MEDIUM, VLLM_VIDEO: Severity.MEDIUM}),
    ("vllm", "0.33.0", {VLLM: Severity.MEDIUM, VLLM_VIDEO: Severity.MEDIUM}),
    ("vllm", "0.34.0", {VLLM_VIDEO: Severity.MEDIUM}), ("vllm", "0.35.0", {})])
def test_the_model_runtimes_after_an_update_that_reads_their_records(tmp_path: Path, name: str, version: str,
                                                                    named: dict[str, Severity]) -> None:
    """No pin names them, so the full scan and the feed alone agree, the releases below 5.5.0 that
    apply `force_model` included. This update reads every saved NVD record; the two-day one the
    ledger measured did not read CVE-2026-145037 (the next test)."""
    _update()
    root = _requirements(tmp_path, f"{name}=={version}")
    assert _feed(run_scan(root).findings) == _feed(run_scan(root, rules=[KNOWN]).findings) == named


def test_the_measured_two_day_update_missed_the_vllm_record() -> None:
    """`aak update --nvd-days 2` read NVD's records modified from 10:24:31 UTC on 2026-12-09:
    CVE-2026-145808 and CVE-2026-149677 changed after that, CVE-2026-145037 at 07:22 that morning."""
    opened = "2026-12-09T10:24:31"
    assert _nvd(TRANSFORMERS)["cve"]["lastModified"] > opened and _nvd(VLLM_VIDEO)["cve"]["lastModified"] > opened
    changed = _nvd(VLLM)["cve"]["lastModified"]
    assert changed.startswith("2026-12-09T07:22") and changed < opened


@pytest.mark.parametrize(("kind", "name", "version", "pin", "cve", "level"), [
    ("package.json", "bb-browser", "0.14.2", BBBROWSER_PIN, BBBROWSER, Severity.HIGH),
    ("requirements.txt", "ag-ui-adk", "0.13.0", AGUIADK_PIN, AGUIADK, Severity.MEDIUM),
    ("package.json", "@open-multi-agent/core", "1.26.0", OMA_PIN, OMA, Severity.MEDIUM)])
def test_the_feed_stands_down_on_the_pins_lines(tmp_path: Path, kind: str, name: str, version: str, pin: str,
                                                cve: str, level: Severity) -> None:
    """A feed that holds the record, as one with a window reaching it does, defers to the pin."""
    _update()
    root = _declare(tmp_path, kind, name, version)
    full = run_scan(root).findings
    assert pin in _ids(full) and cve not in _feed(full)
    assert _feed(run_scan(root, rules=[KNOWN]).findings).get(cve) == level


@pytest.mark.parametrize("files", [
    {"package.json": json.dumps({"name": "app", "dependencies": {"@frontmcp/auth": "1.5.3"}})},
    {"package.json": json.dumps({"name": "app", "dependencies": {"@github/copilot": "1.0.59"}})},
    {"requirements.txt": "pgadmin4==9.19\n"},
    {"docker-compose.yml": f"services:\n  a:\n    image: {_GHCR_AIO}:1.11.0\n"},
    {"docker-compose.yml": "services:\n  a:\n    image: ghcr.io/sgasser/pasteguard:0.9.1\n"},
    {"docker-compose.yml": "services:\n  a:\n    image: ghcr.io/builderz-labs/mission-control:v2.3.0\n"},
    {"docker-compose.yml": "services:\n  a:\n    image: wechatopenai/weknora-app:v0.9.1\n"},
    {"docker-compose.yml": "services:\n  a:\n    image: dpage/pgadmin4:9.19\n"}])
def test_update_adds_nothing_where_no_package_is_named(tmp_path: Path, files: dict[str, str]) -> None:
    _update()
    for name, text in files.items():
        _write(tmp_path, name, text)
    findings = run_scan(tmp_path).findings
    assert _feed(findings) == {} and _feed(findings, LAUNCH) == {}


def test_the_unreported_records_are_reported_by_no_rule(tmp_path: Path) -> None:
    """The follow-ups the ledger names: after `aak update`, nothing in the full scan names them."""
    _update()
    _package_json(tmp_path / "b", "@github/copilot", "1.0.59")
    _compose(tmp_path / "c", "ghcr.io/builderz-labs/mission-control:v2.3.0", "wechatopenai/weknora-app:v0.9.1",
             "casbin/openagent:latest")
    for case in ("b", "c"):
        for finding in run_scan(tmp_path / case).findings:
            assert not set(evidence_cves(finding.evidence)) & set(NOT_REPORTED), finding.rule_id


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
def test_the_bundled_feed_holds_these() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    held = {(e["id"], e["ecosystem"], e["name"])
            for e in [*data["entries"], *data.get("nvd", []), *data.get("launch", [])]}
    assert {(TRANSFORMERS, "PyPI", "transformers"), (OMA, "npm", "@open-multi-agent/core"),
            (VLLM, "PyPI", "vllm"), *((cve, "launch", "eosphoros-ai/DB-GPT") for cve in DBGPT)} <= held


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
def test_the_bundled_feed_stands_down_on_the_pin_s_lines(tmp_path: Path) -> None:
    root = _package_json(tmp_path, "@open-multi-agent/core", "1.26.0")
    full = run_scan(root).findings
    assert OMA_PIN in _ids(full) and OMA not in _feed(full)
    assert _feed(run_scan(root, rules=[KNOWN]).findings).get(OMA) == Severity.MEDIUM


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize(("name", "version", "named"), [
    ("transformers", "5.4.0", {TRANSFORMERS: Severity.HIGH}), ("transformers", "5.24.1", {TRANSFORMERS: Severity.HIGH}),
    ("transformers", "5.25.0", {}), ("vllm", "0.33.0", {VLLM: Severity.MEDIUM}), ("vllm", "0.34.0", {})])
def test_offline_the_bundled_feed_reports_the_model_runtimes(tmp_path: Path, name: str, version: str,
                                                             named: dict[str, Severity]) -> None:
    """The bundled feed holds CVE-2026-145808 and CVE-2026-145037 and not CVE-2026-149677."""
    assert _feed(run_scan(_requirements(tmp_path, f"{name}=={version}")).findings) == named


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize("version", ["0.16.0", "0.16.1", "0.19.0", "0.19.1"])
def test_offline_the_bundled_feed_reports_none_of_circleci_s_records(tmp_path: Path, version: str) -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    rows = [*data["entries"], *data.get("nvd", []), *data.get("launch", [])]
    assert not {e["id"] for e in rows} & set(CIRCLE)
    assert not any(e.get("name") == "@circleci/mcp-server-circleci" for e in rows)
    findings = run_scan(_package_json(tmp_path, "@circleci/mcp-server-circleci", version)).findings
    assert not {cve for f in findings for cve in evidence_cves(f.evidence)} & set(CIRCLE)


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
@pytest.mark.parametrize(("ref", "named"), [
    ("eosphorosai/dbgpt-openai:v0.8.2", DBGPT), ("eosphorosai/dbgpt-openai:v0.8.3", _DBGPT_AT_083)])
def test_offline_the_db_gpt_launch_rows_report(tmp_path: Path, ref: str, named: tuple[str, ...]) -> None:
    findings = run_scan(_compose(tmp_path, ref)).findings
    assert _feed(findings, LAUNCH) == {cve: _DBGPT_LEVEL[cve] for cve in named}


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1211", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the 52 saved records over a window wide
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


# What the watcher files on the ledger without this section: the records whose text matches its
# terms or whose package a pin names. The other 37 came from the work orders or the measurements;
# the section ledgers them too, so a later change to those terms or pins does not file them.
WATCHER_FILES = (FRONTMCP, BRAINTRUST_JS, PASTEGUARD, FASTCRW, CIRCLE_HINT, CIRCLE_REBIND, CIRCLE_SHELL,
                 CIRCLE_PATHS, CIRCLE_REMOTE, AGUIADK, OMA, BBBROWSER, PGADMIN, LOCALOP, PLATFORMATIC)


# The 2026-12-12 section (tests/test_cve_batch_2026_12_12.py) names three of the CircleCI
# records again, for the issues the watcher filed before this section reached main.
_LATER_1212 = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records")


def test_without_this_section_the_watcher_would_file_15(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section (and the 2026-12-12 section, which names
    three of its records again) cut out, the dry run files these 15. No pin names `transformers`
    or `vllm`, so it files none of the three model-runtime records."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, _LATER_1212):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(WATCHER_FILES)


def test_the_watcher_reads_the_new_package_names() -> None:
    pinned = set(_watcher().pinned_packages())
    assert {("npm", "@frontmcp/auth"), ("npm", "@frontmcp/sdk"), ("npm", "bb-browser"), ("PyPI", "ag-ui-adk"),
            ("npm", "@open-multi-agent/core")} <= pinned


def test_no_pin_names_the_model_runtimes() -> None:
    """A pinned name also leaves the repository of that name out of the instruction-file
    benchmark's benign slice, which would drop huggingface/transformers and vllm-project/vllm."""
    pinned = set(_watcher().pinned_packages())
    assert not {("PyPI", "transformers"), ("PyPI", "vllm")} & pinned


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records filed as #1404 to #1406")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-11 section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


def _row(record: str) -> str:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    return row


@pytest.mark.parametrize(("record", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(record: str, issue: str) -> None:
    row = _row(record)
    assert row.rstrip().endswith(f"| {issue} |")
    if record in OUT_OF_SCOPE:
        assert "| **Out of scope**" in row
    elif record in NOT_REPORTED:
        assert "| **Not reported**" in row and "out of scope" not in row.lower()
    elif record in DBGPT:
        assert f"| **Advisory feed**: `{LAUNCH}` reports" in row and "No pin." in row
    elif record in (*FEED_ONLY, *MODEL_RUNTIMES):
        assert f"| **Advisory feed**: `{KNOWN}` reports" in row and "No pin" in row
    elif record in (AIO, PASTEGUARD):
        assert f"| **New image pin** `{RULE_OF[record]}` ({RULES[RULE_OF[record]].severity.name})" in row
    else:
        assert f"| **New pin** `{RULE_OF[record]}` ({RULES[RULE_OF[record]].severity.name})" in row


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


def _score(record: str) -> str:
    """NVD's first CVSS 3.1 score, or its CVSS 4.0 score where the record has no other."""
    metrics = _nvd(record)["cve"]["metrics"]
    if metrics.get("cvssMetricV31"):
        return str(metrics["cvssMetricV31"][0]["cvssData"]["baseScore"])
    return f"{metrics['cvssMetricV40'][0]['cvssData']['baseScore']} (4.0)"


@pytest.mark.parametrize("record", sorted(ISSUES))
def test_the_scores_in_the_rows(record: str) -> None:
    assert _row(record).startswith(f"| {record} | {_score(record)} | ")


def test_the_three_scores_from_cvss_4_0() -> None:
    assert {r for r in ISSUES if _score(r).endswith("(4.0)")} == {CIRCLE_REBIND, CIRCLE_SHELL, CIRCLE_REMOTE}


def test_the_rows_run_by_score() -> None:
    scores = [float(line.split(" | ")[1].split()[0]) for line in _ledger_section_rows()]
    assert scores == sorted(scores, reverse=True)


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {AIO} (not filed): new image pin",
        f"### {ARTEX} (not filed): out of scope",
        f"### {JSONPATH} (not filed): left to the advisory feed",
        f"### {CIRCLE_SHELL}, {CIRCLE_REBIND}, {CIRCLE_REMOTE}, {CIRCLE_PATHS} and {CIRCLE_HINT} (not filed): "
        "left to the advisory feed",
        "### CVE-2026-122789, CVE-2026-139931, CVE-2026-139932, CVE-2026-139929, CVE-2026-139930 and "
        "CVE-2026-145694 (not filed): out of scope",
        f"### {WEKNORA_READER} and {WEKNORA_SQL} (not filed): not reported",
        f"### {EVEROS} (not filed): left to the advisory feed",
        f"### {FRONTMCP} (#1404): new pin",
        f"### {PLATFORMATIC} (not filed): left to the advisory feed",
        f"### {RAY} (not filed): left to the advisory feed",
        f"### {COPILOT} (not filed): not reported",
        f"### {BRAINTRUST_JS} (#1405) and {BRAINTRUST_PY} (not filed): left to the advisory feed",
        f"### {PASTEGUARD} (not filed): new image pin",
        f"### {FASTCRW} (not filed): not reported",
        f"### {TRANSFORMERS} (not filed): left to the advisory feed",
        f"### {LOCALOP} (not filed): left to the advisory feed",
        f"### {GPTME} (not filed): left to the advisory feed",
        f"### {BBBROWSER} (not filed): new pin",
        f"### {IOA_GOAL} and {IOA_TASKS} (not filed): out of scope",
        f"### {', '.join(DBGPT[:-1])} and {DBGPT[-1]} (not filed): left to the advisory feed",
        f"### {MC_AGENTS} and {MC_NODES} (not filed): not reported",
        f"### {CODEXBAR} (not filed): out of scope",
        f"### {F5} (not filed): out of scope",
        f"### {VLLM} (not filed): left to the advisory feed",
        f"### {AGUIADK} (not filed): new pin",
        f"### {OPENAGENT} (not filed): not reported",
        f"### {VLLM_VIDEO} (not filed): left to the advisory feed",
        f"### {OMA} (not filed): new pin",
        f"### {OPENWEBUI} (not filed): left to the advisory feed",
        f"### {METORIAL} (not filed): out of scope",
        f"### {PGADMIN} (#1406): out of scope",
        f"### {CYBERSTRIKE} (not filed): out of scope",
    ]


# Ids the section names besides its 52 records: the records' own advisories, and the records of
# rules and rulings it cites, each ledgered in an earlier section.
_GHSAS = {"GHSA-2895-p8wj-5w38", "GHSA-3pfc-79r8-p8r7", "GHSA-3xjw-9qpc-53mh", "GHSA-4fjg-j32f-7j47",
          "GHSA-4pxc-9x5p-39fc", "GHSA-5jp3-339h-vxqw", "GHSA-86h2-j5rx-38r8", "GHSA-8xjg-jpfh-5257",
          "GHSA-9v26-q86m-gcj3", "GHSA-grm3-hcqf-hm28", "GHSA-h8xp-g5cq-35xw", "GHSA-hvvp-67p3-j379",
          "GHSA-jhvp-j8pf-5vh5", "GHSA-jwj7-74jh-p5c4", "GHSA-m853-89x5-hc89", "GHSA-m9x7-h9px-p447",
          "GHSA-q94x-p9rc-q89f", "GHSA-r37r-c88r-h2wf", "GHSA-vmv4-587g-282m", "GHSA-vrmv-j47v-jqpc",
          "GHSA-xgh8-qwjh-q853", "GHSA-xv5j-cwgj-22r4", "GHSA-xwg7-7579-vg67"}
_CITED = {"CVE-2026-145660", "CVE-2026-143869", "CVE-2026-67531", "CVE-2026-137681"}


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a record held for later must not appear."""
    assert set(_IDS.findall(_ledger_section())) == {*ISSUES, *_GHSAS, *_CITED}
    ledger = LEDGER.read_text(encoding="utf-8")
    for cve in _CITED:
        assert ledger.count(cve) > _ledger_section().count(cve), cve


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("`@frontmcp/auth` 0.8.0, 1.0.0 and 1.5.3 add the claim and 1.5.4 (f741765e, PR 502) does not",
                 "0.12.0 moves the hub registration into `bb-browser-daemon`",
                 "0.7.0 takes no route keyword arguments, 0.8.0 to 0.13.0 leave the state route bare",
                 "1.4.0 has no `path-safety.js`, 1.5.0 adds the check that follows the link",
                 "5.5.0 makes it a static method without it, which 5.24.1 keeps",
                 "v0.31.0 has no `structured_decisions` package",
                 "GHCR's `latest` was the 1.11.0 digest",
                 "Fixed in 0.9.2 (09d052fd, PR 163)",
                 "each the digest of its 0.4.2 build on 2026-12-11",
                 "(`api.osv.dev` answered 404 for both)",
                 "`aak update --ecosystems npm --nvd-days 3` from an empty home",
                 "PR 6343 (merged 2026-12-02) and PR 6578 (merged 2026-12-04)",
                 "closed unmerged on 2026-11-15",
                 "answered no record for `vllm` 0.32.0, 0.33.0 or 0.33.1 on 2026-12-11",
                 "this one last changed at 07:22 UTC that day"):
        assert text in section, text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1], count=1) == (
        "## 2026-12-11 (LABEL): 3 records filed as #1404 to #1406 and 49 the watcher has not filed, 6 pinned by "
        "new rules, 25 left to the advisory feed, 7 not reported, 14 out of scope, 6 new rules")
    assert (len(RULE_OF), len(FEED_ONLY) + len(MODEL_RUNTIMES) + len(DBGPT), len(NOT_REPORTED),
            len(OUT_OF_SCOPE)) == (6, 25, 7, 14)
    assert sum(1 for issue in ISSUES.values() if issue != "not filed") == 3
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW_RULES, KNOWN, LAUNCH}


_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Above the 2026-12-10 (b) section; any section above it is dated 2026-12-11 or later."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    above = [m.group(1) for m in _DATED.finditer(text) if m.start() < match.start()]
    assert all(day >= "2026-12-11" for day in above)
    batch_b = re.search(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records", text)
    assert batch_b and match.start() < batch_b.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1211", REPO / "scripts" / "cve_latency.py")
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
            assert shipped[cve][0].isoformat() == "2026-12-11" and cve not in out_of_scope, cve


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
