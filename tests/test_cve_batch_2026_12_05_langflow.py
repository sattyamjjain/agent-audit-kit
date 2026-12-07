"""2026-12-05 dispositions: #1319 to #1324, six Langflow records of IBM bulletin 7297616.

Six new rules, one per record, PyPI `langflow` from 1.0.0 below 1.13.1, IBM's range and fix,
beside the CRITICAL 1.13.0 row and the six rules of 2026-12-03 and 2026-12-04. An MCP tool
listing that runs a stored flow's custom component code before the administrator-only check
(CVE-2026-128876, #1319), an AST denylist bypass with code-as-data patterns (CVE-2026-120069,
#1320), commands run with elevated privileges (CVE-2026-120601, #1321), an expression
evaluation past the assistant's code scan (CVE-2026-122088, #1322), code neutralization
(CVE-2026-127065, #1323) and a collision between user and flow storage (CVE-2026-127067,
#1324). The code was read at Langflow's release tags; where it differs from IBM's range the
rule says so. NVD's records are saved unedited under tests/fixtures/nvd_cna, and
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
BULLETIN = "https://www.ibm.com/support/pages/node/7297616"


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


LISTING, DENYLIST, COMMANDS = "CVE-2026-128876", "CVE-2026-120069", "CVE-2026-120601"
EXPRESSION, NEUTRALIZE, STORAGE = "CVE-2026-122088", "CVE-2026-127065", "CVE-2026-127067"

LISTING_PIN = "AAK-MCP-LANGFLOW-CVE-2026-128876-001"
DENYLIST_PIN = "AAK-LANGFLOW-CVE-2026-120069-001"
COMMANDS_PIN = "AAK-LANGFLOW-CVE-2026-120601-001"
EXPRESSION_PIN = "AAK-LANGFLOW-CVE-2026-122088-001"
NEUTRALIZE_PIN = "AAK-LANGFLOW-CVE-2026-127065-001"
STORAGE_PIN = "AAK-LANGFLOW-CVE-2026-127067-001"

LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"
LF_TOOLCALL = "AAK-MCP-LANGFLOW-CVE-2026-128867-001"
LF_EARLIER = ("AAK-MCP-LANGFLOW-CVE-2026-128877-001", "AAK-LANGFLOW-CVE-2026-127066-001",
              "AAK-MCP-LANGFLOW-CVE-2026-120628-001", "AAK-LANGFLOW-CVE-2026-115550-001",
              "AAK-LANGFLOW-CVE-2026-115555-001", LF_TOOLCALL)

# rule -> (CVE, CWE, fixture, OWASP MCP ids, OWASP Agentic ids, Adversa id)
NEW: dict[str, tuple[str, str, str, list[str], list[str], str]] = {
    LISTING_PIN: (LISTING, "CWE-284", "cve-2026-128876-langflow", ["MCP05:2025", "MCP02:2025", "MCP04:2025"],
                  ["ASI03", "ASI04", "ASI05"], "ADV-INJECT-05"),
    DENYLIST_PIN: (DENYLIST, "CWE-693", "cve-2026-120069-langflow", [], ["ASI04", "ASI05"], "ADV-INJECT-05"),
    COMMANDS_PIN: (COMMANDS, "CWE-78", "cve-2026-120601-langflow", [], ["ASI03", "ASI04", "ASI05"], "ADV-VALID-01"),
    EXPRESSION_PIN: (EXPRESSION, "CWE-95", "cve-2026-122088-langflow", [], ["ASI04", "ASI05"], "ADV-INJECT-05"),
    NEUTRALIZE_PIN: (NEUTRALIZE, "CWE-94", "cve-2026-127065-langflow", [], ["ASI04", "ASI05"], "ADV-INJECT-05"),
    STORAGE_PIN: (STORAGE, "CWE-639", "cve-2026-127067-langflow", [], ["ASI03", "ASI04"], "ADV-AUTH-01"),
}
LANGFLOW_PINS = tuple(sorted(NEW))

# issue -> (CVE, the rule its ledger row names)
ISSUES: dict[str, tuple[str, str]] = {
    "#1319": (LISTING, LISTING_PIN),
    "#1320": (DENYLIST, DENYLIST_PIN),
    "#1321": (COMMANDS, COMMANDS_PIN),
    "#1322": (EXPRESSION, EXPRESSION_PIN),
    "#1323": (NEUTRALIZE, NEUTRALIZE_PIN),
    "#1324": (STORAGE, STORAGE_PIN),
}

# Records of the bulletin that are not disposed here. The watcher skips any id the ledger
# names, so the section must not name them, or they would never be filed.
UNDISPOSED_SIBLINGS = ("CVE-2026-120054", "CVE-2026-120039")

# The records the 2026-12-07 held wave joined to these rules (one fix, one row): the
# decorator and metaclass denylist record, the normal-privilege command record and the
# virtual flow id record. tests/test_cve_batch_2026_12_07_langflow.py holds their reasoning.
JOINED_LATER: dict[str, tuple[str, ...]] = {
    DENYLIST_PIN: ("CVE-2026-120039",),
    COMMANDS_PIN: ("CVE-2026-120054",),
    STORAGE_PIN: ("CVE-2026-120073",),
}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (LISTING, "IBM Langflow OSS 1.0.0 through 1.13.0 Model Context Protocol (MCP) tool-listing interface is "
              "intended to advertise saved flows as tools"),
    (DENYLIST, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to execute "
               "arbitrary code due to an AST denylist bypass allowing code-as-data patterns to evade the check."),
    (COMMANDS, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated user to execute arbitrary "
               "commands with elevated privileges on the system due to improper validation of user supplied "
               "input."),
    (EXPRESSION, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to execute "
                 "arbitrary code due to improper neutralization of special elements used in an expression "
                 "evaluation."),
    (NEUTRALIZE, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to execute "
                 "arbitrary code due to improper neutralization of special elements used in code."),
    (STORAGE, "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to obtain "
              "sensitive information, tamper with data, or cause a denial of service due to improper "
              "authorization controls leading to a namespace collision between user and flow storage."),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == "psirt@us.ibm.com"
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize("rule_id", LANGFLOW_PINS)
def test_scores_decide_each_band(rule_id: str) -> None:
    cve, cwe, *_ = NEW[rule_id]
    record = _nvd(cve)["cve"]
    (metric,) = record["metrics"]["cvssMetricV31"]
    data = metric["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (8.8, "HIGH")
    assert data["vectorString"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert RULES[rule_id].severity is Severity.HIGH
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == [cwe]
    assert f"CVSS 3.1 8.8, {cwe}, IBM bulletin 7297616" in RULES[rule_id].description


@pytest.mark.parametrize("cve", sorted(c for c, _r in ISSUES.values()))
def test_records_name_ibm_bulletin_7297616(cve: str) -> None:
    record = _nvd(cve)["cve"]
    assert [r["url"] for r in record["references"]] == [BULLETIN]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("IBM", "Langflow OSS")
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": "1.13.0", "versionType": "semver",
                                 "status": "affected"}]
    assert "packageURL" not in data


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", LANGFLOW_PINS)
def test_rule_metadata(rule_id: str) -> None:
    cve, _cwe, _fixture, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve, *JOINED_LATER.get(rule_id, ())]
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references
    assert "`latest` was 1.13.5 on 2026-12-05" in rule.limitations
    assert "from 1.0.0 below 1.13.1" in rule.title
    assert rule_id.startswith("AAK-MCP-") is bool(mcp)
    if not mcp:
        assert "Not an MCP surface." in rule.limitations or "IBM's record names no MCP surface" in rule.limitations


@pytest.mark.parametrize("rule_id", LANGFLOW_PINS)
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations
    assert "`langflow-base`, `lfx` and the `langflowai/langflow` image are not read" in limitations


@pytest.mark.parametrize("rule_id", LANGFLOW_PINS)
def test_fixture_pairs(rule_id: str) -> None:
    fixture = NEW[rule_id][2]
    assert (CVES / fixture / "vulnerable" / "requirements.txt").read_text() == "langflow==1.13.0\n"
    assert (CVES / fixture / "negative" / "requirements.txt").read_text() == "langflow==1.13.1\n"
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number == 1
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg,
                 p.fix_label))
    row = (("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None, "1.13.1 (IBM bulletin 7297616)")
    assert rows == {rule_id: [row] for rule_id in NEW}


def test_the_older_rows_stand() -> None:
    rows = {(p.rule_id, p.names): (p.floor, p.introduced, p.requires_version) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[(LF_OLD, ("langflow",))] == ((1, 13, 0), (1, 0, 0), False)
    for rule_id in LF_EARLIER:
        assert rows[(rule_id, ("langflow",))] == ((1, 13, 1), (1, 0, 0), True)


@pytest.mark.parametrize(("issue", "cve"), sorted((i, c) for i, (c, _r) in ISSUES.items()))
def test_each_record_is_named_by_its_own_rule_alone(issue: str, cve: str) -> None:
    assert _names_cve(cve) == [ISSUES[issue][1]]


def test_the_listing_record_is_not_folded_into_the_tool_call_rule() -> None:
    """One commit fixed both requests; IBM records two, and each has its rule."""
    assert RULES[LF_TOOLCALL].cve_references == ["CVE-2026-128867"]
    assert "CVE-2026-128867" not in RULES[LISTING_PIN].cve_references
    assert "The same commit fixed the tool call that the bulletin's tool-call record describes." in (
        RULES[LISTING_PIN].description)
    assert f"fires {LF_TOOLCALL}, the tool-call record the same commit fixed" in RULES[LISTING_PIN].limitations


# ---- what the pins report -------------------------------------------------------------------


@pytest.mark.parametrize(("line", "new", "old"), [
    ("langflow==0.6.12", False, False),       # below IBM's range
    ("langflow==1.0.0", True, True),          # IBM's lower bound
    ("langflow==1.1.1", True, True),          # no MCP server yet, still IBM's range
    ("langflow==1.12.5", True, True),         # the listing instantiates components
    ("langflow==1.12.6", True, True),         # 9652930d: the listing no longer does, still IBM's range
    ("langflow==1.12.8", True, True),         # no expression-evaluation check, bare storage ids
    ("langflow==1.12.9", True, True),         # backports 5202739f and 0883e776, not 9567e202
    ("langflow==1.12.10", True, True),
    ("langflow==1.13.0.dev47", True, False),  # a pre-release reads as 1.13.0
    ("langflow==1.13.0", True, False),        # passed the CRITICAL row, inside these records
    ("langflow==1.13.1rc0", False, False),    # a release candidate reads as 1.13.1
    ("langflow==1.13.1", False, False),       # IBM's fix
    ("langflow==1.13.5", False, False),       # `latest` on 2026-12-05
    ("langflow", False, True),                # the new rows need a version
    ("langflow>=1.13,<1.14", True, False),
    ("langflow>=1.13.1", False, False),
])
def test_langflow_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert {rule_id: rule_id in found for rule_id in LANGFLOW_PINS} == dict.fromkeys(LANGFLOW_PINS, new)
    assert (LF_OLD in found) is old
    assert {rule_id: rule_id in found for rule_id in LF_EARLIER} == dict.fromkeys(LF_EARLIER, new)


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_mcp(tmp_path / "b", "uvx", "langflow")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_mcp(tmp_path / "c", "uvx", "langflow@1.13.1")))
    assert set(LANGFLOW_PINS) <= set(_pin_ids(_uv_lock(tmp_path / "d", "langflow", "1.12.10")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_uv_lock(tmp_path / "e", "langflow", "1.13.1")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_package_json(tmp_path / "f", "langflow", "1.5.1")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "g", "langflow-base==0.12.0")))
    assert not set(LANGFLOW_PINS) & set(_pin_ids(_requirements(tmp_path / "h", "lfx==1.12.0")))


@pytest.mark.parametrize("cve", sorted(c for c, _r in ISSUES.values()))
def test_records_map_to_pypi_through_the_package_map(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == [("PyPI", "langflow", "map")]
    (entry,) = _entries(cve)
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": "1.13.0"}]


@pytest.mark.parametrize(("version", "pinned"), [
    ("0.6.12", False),
    ("1.12.10", True),
    ("1.13.0", True),     # each pin reports its own CVE on the line, so the feed stands down
    ("1.13.1", False),
])
def test_langflow_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool) -> None:
    _cache(*(cve for cve, _rule in ISSUES.values()))
    root = _uv_lock(tmp_path, "langflow", version)
    found = _rule_ids(root)
    for cve, rule_id in ISSUES.values():
        assert (rule_id in found) is pinned
        assert not _known(root, cve)


def test_the_feed_reports_the_records_where_no_pin_does(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The stand-down is what keeps the feed quiet above; with the pins off it reports each record."""
    _cache(*(cve for cve, _rule in ISSUES.values()))
    root = _uv_lock(tmp_path, "langflow", "1.13.0")
    findings = run_scan(root, exclude_rules=list(NEW)).findings
    fed = {cve for cve, _rule in ISSUES.values() if any(f.rule_id == KNOWN and cve in f.evidence for f in findings)}
    assert fed == {cve for cve, _rule in ISSUES.values()}


# ---- what each rule says about the code -----------------------------------------------------


def test_the_listing_rule_states_the_code_reading() -> None:
    """The code puts the fix in 1.12.6 and 1.13.0; the rule follows IBM and says so."""
    rule = RULES[LISTING_PIN]
    assert "v1.12.6 and v1.13.0 build it without instantiating components (9652930d" in rule.description
    assert "Langflow PR 16047" in rule.description
    assert "The range is IBM's, not the code's" in rule.limitations
    assert "1.12.6 to 1.12.8 and 1.13.0 no longer instantiate components" in rule.limitations
    assert "absent at v1.1.1 and present at 1.1.2" in rule.limitations


def test_the_expression_rule_names_the_fix_and_the_backport() -> None:
    rule = RULES[EXPRESSION_PIN]
    assert "5202739f, Langflow PR 16055" in rule.description and "v1.12.9, which backports it" in rule.description
    assert "`DataFrame.eval`" in rule.description and "`pandas.eval`" in rule.description
    assert "IBM does not name the commit; it was matched by the record's wording." in rule.description
    assert "1.13.1rc0 and rc1 were uploaded before 5202739f was committed" in rule.limitations


def test_the_storage_rule_says_the_backport_left_it_out() -> None:
    rule = RULES[STORAGE_PIN]
    assert "9567e202, Langflow PR 15982" in rule.description
    assert "The 1.12.9 backport left this fix out (Langflow PR 16119)" in rule.description
    assert "1.12.10 are reported and, by the code, still affected" in rule.limitations


@pytest.mark.parametrize(("rule_id", "phrase"), [
    (DENYLIST_PIN, "the fix was not traced to one commit"),
    (COMMANDS_PIN, "the fix was not traced"),
    (NEUTRALIZE_PIN, "the fix was not traced to one of the 34 commits"),
])
def test_untraced_rules_say_so(rule_id: str, phrase: str) -> None:
    rule = RULES[rule_id]
    assert phrase in rule.description
    assert "was not checked against the code" in rule.limitations


def test_no_rule_text_names_an_undisposed_sibling() -> None:
    """Naming a record a rule does not cover would send a reader to the wrong rule. Since the
    2026-12-07 held wave a rule names a sibling only where it carries it."""
    for rule_id in NEW:
        rule = RULES[rule_id]
        for cve in UNDISPOSED_SIBLINGS:
            named = cve in rule.description or cve in rule.limitations
            assert named is (cve in JOINED_LATER.get(rule_id, ())), (rule_id, cve)


# ---- the ledger -----------------------------------------------------------------------------


# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-05 \((?:unreleased|v\d+\.\d+\.\d+)\): #1319 to #1324")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-05 section for #1319 to #1324 is missing"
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
    assert f"`{rule_id}`" in rows[0] and "**New pin**" in rows[0] and "(HIGH)" in rows[0]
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
        "## 2026-12-05 (LABEL): #1319 to #1324, six Langflow records of IBM's bulletin, 6 new rules")
    assert len(NEW) == 6 and all(rule_id in RULES for rule_id in NEW)
    named = {rule_id for line in _ledger_section_rows() for rule_id in NEW if f"`{rule_id}`" in line}
    assert named == set(NEW)


def test_the_section_names_no_undisposed_sibling() -> None:
    """The watcher treats any id in the ledger as tracked (`cve_watcher._already_tracked`)."""
    section = _ledger_section()
    assert not [cve for cve in UNDISPOSED_SIBLINGS if cve in section]


def test_the_section_sits_above_the_2026_12_04_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-04 ")
