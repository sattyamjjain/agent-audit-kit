"""2026-12-07 held wave, Langflow: the last sixteen records of IBM bulletin 7297616.

The watcher held these sixteen behind its cap and filed two of them on 7 Dec, as #1353 and
#1354. All sixteen are Langflow OSS 1.0.0 through 1.13.0, fixed in 1.13.1, the release the thirteen bulletin rules of 2026-12-03 to
2026-12-06 already report, so they are disposed one fix, one row:

* three join the 2026-12-05 rule of their flaw: CVE-2026-120039 (decorator and metaclass calls the
  AST denylist missed) the denylist rule, CVE-2026-120054 (the normal-privilege command record)
  the command rule, CVE-2026-120073 (a flow at another user's virtual flow id) the storage rule;
* the other thirteen share three new rules, one per kind of flaw no earlier rule names: five
  disclosures (AAK-LANGFLOW-CVE-2026-115549-001, HIGH), four requests sent where a signed-in user
  chose (AAK-LANGFLOW-CVE-2026-120038-001, MEDIUM) and four authorization gaps
  (AAK-LANGFLOW-CVE-2026-120078-001, HIGH).

The code was read at Langflow's release tags; where it puts a fix before 1.13.1 the rule says
so and keeps IBM's range. NVD's records are saved unedited under tests/fixtures/nvd_cna, and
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
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
BULLETIN = "https://www.ibm.com/support/pages/node/7297616"

DISCLOSURE_PIN = "AAK-LANGFLOW-CVE-2026-115549-001"
DESTINATION_PIN = "AAK-LANGFLOW-CVE-2026-120038-001"
AUTHZ_PIN = "AAK-LANGFLOW-CVE-2026-120078-001"
DENYLIST_PIN = "AAK-LANGFLOW-CVE-2026-120069-001"
COMMANDS_PIN = "AAK-LANGFLOW-CVE-2026-120601-001"
STORAGE_PIN = "AAK-LANGFLOW-CVE-2026-127067-001"
LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"

# record -> (CVSS 3.1 score, CWE, the rule that carries it)
RECORDS: dict[str, tuple[float, str, str]] = {
    "CVE-2026-115549": (7.5, "CWE-116", DISCLOSURE_PIN),
    "CVE-2026-120079": (6.5, "CWE-201", DISCLOSURE_PIN),
    "CVE-2026-120598": (6.5, "CWE-209", DISCLOSURE_PIN),
    "CVE-2026-128879": (5.5, "CWE-532", DISCLOSURE_PIN),
    "CVE-2026-120087": (4.3, "CWE-22", DISCLOSURE_PIN),
    "CVE-2026-120038": (6.5, "CWE-863", DESTINATION_PIN),
    "CVE-2026-120083": (5.4, "CWE-918", DESTINATION_PIN),
    "CVE-2026-128866": (6.5, "CWE-918", DESTINATION_PIN),
    "CVE-2026-128878": (6.4, "CWE-918", DESTINATION_PIN),
    "CVE-2026-120078": (7.5, "CWE-639", AUTHZ_PIN),
    "CVE-2026-127061": (6.5, "CWE-639", AUTHZ_PIN),
    "CVE-2026-120071": (5.4, "CWE-284", AUTHZ_PIN),
    "CVE-2026-120077": (4.2, "CWE-284", AUTHZ_PIN),
    "CVE-2026-120039": (6.5, "CWE-184", DENYLIST_PIN),
    "CVE-2026-120054": (6.3, "CWE-78", COMMANDS_PIN),
    "CVE-2026-120073": (5.4, "CWE-639", STORAGE_PIN),
}

# new rule -> (severity, fixture, OWASP Agentic ids, Adversa id, AICM tags)
NEW: dict[str, tuple[Severity, str, list[str], str, list[str]]] = {
    DISCLOSURE_PIN: (Severity.HIGH, "cve-2026-115549-langflow", ["ASI03", "ASI04"], "ADV-TOKEN-06",
                     ["AIS-07", "DSP-17", "LOG-08", "STA-08"]),
    DESTINATION_PIN: (Severity.MEDIUM, "cve-2026-120038-langflow", ["ASI02", "ASI03", "ASI04"], "ADV-SSRF-02",
                      ["I&S-04", "DSP-17", "STA-08"]),
    AUTHZ_PIN: (Severity.HIGH, "cve-2026-120078-langflow", ["ASI03", "ASI04", "ASI05"], "ADV-AUTH-01",
                ["AIS-07", "IAM-01", "STA-08"]),
}

# joined rule -> (its own record, the record it gained, its fixture)
JOINED: dict[str, tuple[str, str, str]] = {
    DENYLIST_PIN: ("CVE-2026-120069", "CVE-2026-120039", "cve-2026-120069-langflow"),
    COMMANDS_PIN: ("CVE-2026-120601", "CVE-2026-120054", "cve-2026-120601-langflow"),
    STORAGE_PIN: ("CVE-2026-127067", "CVE-2026-120073", "cve-2026-127067-langflow"),
}

# The bulletin's thirteen records ledgered from 2026-12-03 to 2026-12-06; with these sixteen,
# all twenty-nine.
EARLIER = ("CVE-2026-128877", "CVE-2026-127066", "CVE-2026-120628", "CVE-2026-115550", "CVE-2026-115555",
           "CVE-2026-128867", "CVE-2026-128876", "CVE-2026-120069", "CVE-2026-120601", "CVE-2026-122088",
           "CVE-2026-127065", "CVE-2026-127067", "CVE-2026-120068")
BULLETIN_RULES = tuple(sorted({p.rule_id for p in mcp_cve_pins_2026_07._PINS
                               if p.names == ("langflow",) and p.floor == (1, 13, 1)}))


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


def _fed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: level for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


def _level(score: float) -> Severity:
    return Severity.HIGH if score >= 7.0 else Severity.MEDIUM


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    ("CVE-2026-115549", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote attacker to obtain sensitive "
                        "information due to improper input validation."),
    ("CVE-2026-120038", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated attacker to obtain "
                        "provider credentials due to improper credential-to-endpoint binding in the unified "
                        "model-instantiation path."),
    ("CVE-2026-120039", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated attacker to execute "
                        "denylisted operations and read arbitrary files"),
    ("CVE-2026-120054", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated user to execute "
                        "arbitrary commands with normal user privileges"),
    ("CVE-2026-120073", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated attacker to access "
                        "and delete another user's information by creating a flow with a predictable virtual "
                        "flow identifier"),
    ("CVE-2026-120078", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "execute arbitrary code due to an authorization bypass resulting from improper "
                        "enforcement of administrator-only code execution policies on stored workflow "
                        "definitions."),
    ("CVE-2026-120079", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information due to an improper mask identifier in jq expressions"),
    ("CVE-2026-120087", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an authenticated attacker to traverse "
                        "directories on the system."),
    ("CVE-2026-120598", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information due to information exposure through an error message."),
    ("CVE-2026-128879", "IBM Langflow OSS 1.0.0 through 1.13.0 logging component is intended to mask credential "
                        "values"),
    ("CVE-2026-127061", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information due to a broken object level authorization vulnerability."),
    ("CVE-2026-120071", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information and cause a denial of service due to improper access "
                        "control."),
    ("CVE-2026-120077", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "bypass security restrictions due to improper access control."),
    ("CVE-2026-120083", "IBM Langflow OSS 1.0.0 through 1.13.0 is vulnerable to server-side request forgery"),
    ("CVE-2026-128866", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information due to a server-side request forgery vulnerability."),
    ("CVE-2026-128878", "IBM Langflow OSS 1.0.0 through 1.13.0 could allow a remote authenticated attacker to "
                        "obtain sensitive information due to a server-side request forgery vulnerability."),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == "psirt@us.ibm.com"
    assert record["published"].startswith("2026-12-03T")
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_scores_and_weaknesses(cve: str) -> None:
    score, cwe, _rule = RECORDS[cve]
    record = _nvd(cve)["cve"]
    (metric,) = record["metrics"]["cvssMetricV31"]
    assert metric["source"] == "psirt@us.ibm.com"
    assert metric["type"] == ("Primary" if cve == "CVE-2026-115549" else "Secondary")
    data = metric["cvssData"]
    assert data["baseScore"] == score and Severity(data["baseSeverity"].lower()) is _level(score)
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == [cwe]


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_records_name_ibm_bulletin_7297616(cve: str) -> None:
    record = _nvd(cve)["cve"]
    assert [r["url"] for r in record["references"]] == [BULLETIN]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("IBM", "Langflow OSS")
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": "1.13.0", "versionType": "semver",
                                 "status": "affected"}]
    assert "packageURL" not in data


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_records_map_to_pypi_through_the_package_map(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == [("PyPI", "langflow", "map")]
    (entry,) = _entries(cve)
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": "1.13.0"}]


# ---- one fix, one row -----------------------------------------------------------------------


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [RECORDS[cve][2]]


@pytest.mark.parametrize("rule_id", sorted({*NEW, *JOINED}))
def test_each_rule_is_at_the_level_of_its_highest_record(rule_id: str) -> None:
    """A MEDIUM record on a HIGH rule is reported at HIGH, and the rule says so."""
    rule = RULES[rule_id]
    mine = [cve for cve, (_s, _c, r) in RECORDS.items() if r == rule_id]
    if rule_id in JOINED:
        assert rule.severity is Severity.HIGH and all(_level(RECORDS[cve][0]) is Severity.MEDIUM for cve in mine)
    else:
        assert rule.severity is max(_level(RECORDS[cve][0]) for cve in mine)
    for cve in mine:
        if _level(RECORDS[cve][0]) is not rule.severity:
            assert cve in rule.limitations, (rule_id, cve)
    assert ("MEDIUM in IBM's record" in rule.limitations) is (rule.severity is Severity.HIGH)


def test_every_record_of_the_bulletin_is_on_a_rule_and_in_the_ledger() -> None:
    """IBM's bulletin lists twenty-nine records; with these sixteen every one has its rule."""
    ledger = LEDGER.read_text(encoding="utf-8")
    bulletin = (*EARLIER, *RECORDS)
    assert len(set(bulletin)) == 29
    for cve in bulletin:
        (rule_id,) = _names_cve(cve)
        assert rule_id in BULLETIN_RULES and cve in ledger
    assert len(BULLETIN_RULES) == 16


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_new_rule_metadata(rule_id: str) -> None:
    severity, _fixture, agentic, adversa, aicm = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references[0] == rule_id[len("AAK-LANGFLOW-"):-len("-001")]
    assert sorted(rule.cve_references) == sorted(c for c, (_s, _w, r) in RECORDS.items() if r == rule_id)
    assert rule.severity is severity
    assert rule.owasp_mcp_references == [] and not rule_id.startswith("AAK-MCP-")
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert rule.aicm_references == aicm
    assert "from 1.0.0 below 1.13.1" in rule.title
    assert "IBM bulletin 7297616 (1.0.0 through 1.13.0, fixed in 1.13.1)" in rule.description
    assert "`latest` was 1.13.5 on 2026-12-07" in rule.limitations
    assert "IBM's records name no MCP surface" in rule.limitations
    assert rule_id in PIN_TABLE_FIXABLE


@pytest.mark.parametrize("rule_id", sorted({*NEW, *JOINED}))
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations
    assert "`langflow-base`, `lfx` and the `langflowai/langflow` image are not read" in limitations


@pytest.mark.parametrize("rule_id", sorted(JOINED))
def test_joined_rules_name_both_records(rule_id: str) -> None:
    own, joined, _fixture = JOINED[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [own, joined]
    assert joined in rule.description and joined in rule.limitations
    assert "After `aak update` both records reach AAK-KNOWN-VULN-001" in rule.limitations


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW or p.rule_id in JOINED:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg,
                 p.fix_label))
    row = (("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None, "1.13.1 (IBM bulletin 7297616)")
    assert rows == {rule_id: [row] for rule_id in (*NEW, *JOINED)}
    rows_old = {(p.rule_id, p.names): (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows_old[(LF_OLD, ("langflow",))] == ((1, 13, 0), (1, 0, 0))


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    fixture = NEW[rule_id][1]
    assert (CVES / fixture / "vulnerable" / "requirements.txt").read_text() == "langflow==1.13.0\n"
    assert (CVES / fixture / "negative" / "requirements.txt").read_text() == "langflow==1.13.1\n"
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number == 1
    assert vulnerable[0].cve_references == RULES[rule_id].cve_references
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


@pytest.mark.parametrize("rule_id", sorted(JOINED))
def test_the_joined_rules_fixtures_report_the_joined_record(rule_id: str) -> None:
    own, joined, fixture = JOINED[rule_id]
    (finding,) = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert finding.cve_references == [own, joined] and finding.severity is Severity.HIGH
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


# ---- what the pins report -------------------------------------------------------------------


_FIXED_AFTER_1_13_1 = frozenset(
    p.rule_id for p in mcp_cve_pins_2026_07._PINS
    if p.names == ("langflow",) and p.floor is not None and p.floor > (1, 13, 1))


@pytest.mark.parametrize(("line", "new", "old"), [
    ("langflow==0.6.12", False, False),       # below IBM's range
    ("langflow==1.0.0", True, True),          # IBM's lower bound
    ("langflow==1.2.0", True, True),          # no public-flow virtual ids yet, IBM's range
    ("langflow==1.9.0", True, True),          # the unified model path arrives
    ("langflow==1.12.2", True, True),         # no jq guard
    ("langflow==1.12.6", True, True),         # the bypassable jq guard, no virtual-id check
    ("langflow==1.12.7", True, True),         # 5cba935a, 06e1b2c8 and 606c4e0b, still IBM's range
    ("langflow==1.12.8", True, True),
    ("langflow==1.12.9", True, True),         # backports c6acf282, e810db60 and 2d058f46
    ("langflow==1.12.10", True, True),
    ("langflow==1.13.0.dev47", True, False),  # a pre-release reads as 1.13.0
    ("langflow==1.13.0", True, False),        # past the CRITICAL row, inside these records
    ("langflow==1.13.1rc0", False, False),    # a release candidate reads as 1.13.1
    ("langflow==1.13.1", False, False),       # IBM's fix
    ("langflow==1.13.5", False, False),       # `latest` on 2026-12-07
    ("langflow==1.14.0rc0", False, False),
    ("langflow", False, True),                # the rows need a version
    ("langflow>=1.13,<1.14", True, False),
    ("langflow>=1.13.1", False, False),
])
def test_langflow_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    rules = (*NEW, *JOINED)
    assert {rule_id: rule_id in found for rule_id in rules} == dict.fromkeys(rules, new)
    assert (LF_OLD in found) is old
    # Rows fixed after 1.13.1 (IBM's December bulletins, 2026-12-18) fire on these lines too;
    # tests/test_cve_batch_2026_12_17_langflow.py counts them. Here: every row fixed by 1.13.1.
    assert len([r for r in found if "LANGFLOW" in r and r not in _FIXED_AFTER_1_13_1]) == (
        (16 if new else 0) + (1 if old else 0))


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(NEW) <= set(_pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.0")))
    assert not set(NEW) & set(_pin_ids(_mcp(tmp_path / "b", "uvx", "langflow")))
    assert not set(NEW) & set(_pin_ids(_mcp(tmp_path / "c", "uvx", "langflow@1.13.1")))
    assert set(NEW) <= set(_pin_ids(_uv_lock(tmp_path / "d", "langflow", "1.12.10")))
    assert not set(NEW) & set(_pin_ids(_uv_lock(tmp_path / "e", "langflow", "1.13.1")))
    assert not set(NEW) & set(_pin_ids(_requirements(tmp_path / "f", "langflow-base==0.12.0")))
    assert not set(NEW) & set(_pin_ids(_requirements(tmp_path / "g", "lfx==1.12.0")))


@pytest.mark.parametrize(("version", "pinned"), [
    ("0.6.12", False),
    ("1.0.0", True),
    ("1.12.10", True),
    ("1.13.0", True),
    ("1.13.1", False),
])
def test_langflow_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool) -> None:
    """After `aak update` the feed holds all sixteen; each rule naming them stands it down."""
    _cache(*RECORDS)
    root = _uv_lock(tmp_path, "langflow", version)
    findings = run_scan(root).findings
    carriers = {rule_id for _score, _cwe, rule_id in RECORDS.values()}
    assert (carriers & {f.rule_id for f in findings}) == (carriers if pinned else set())
    assert not set(_fed(findings)) & set(RECORDS)


def test_the_feed_reports_each_record_at_its_own_level_where_no_pin_does(tmp_path: Path) -> None:
    """The stand-down is what keeps the feed quiet above; with the rows off it reports all sixteen,
    HIGH for the two HIGH records and MEDIUM for the rest, as it did before these rules."""
    _cache(*RECORDS)
    root = _uv_lock(tmp_path, "langflow", "1.13.0")
    findings = run_scan(root, exclude_rules=[*NEW, *JOINED]).findings
    fed = {cve: level for cve, level in _fed(findings).items() if cve in RECORDS}
    assert fed == {cve: _level(score) for cve, (score, _c, _r) in RECORDS.items()}


# ---- what each rule says about the code -----------------------------------------------------


@pytest.mark.parametrize(("rule_id", "phrases"), [
    (DISCLOSURE_PIN, ("5cba935a (Langflow PR 15782) in v1.12.7", "below v1.12.3 there is no guard",
                      "06e1b2c8 (Langflow PR 15783) in v1.12.7", "e810db60 (Langflow PR 16042)",
                      "not at v1.12.8 or v1.13.0", "their fixes were not traced")),
    (DESTINATION_PIN, ("c6acf282 (Langflow PR 15944", "`ensure_credential_endpoint_allowed`",
                       "not at v1.12.8 or v1.13.0", "their fixes were not traced",
                       "which change answers which record was not established")),
    (AUTHZ_PIN, ("none of the four fixes was traced to a commit", "4ca41fcd (Langflow PR 15781",
                 "whether it answers the record was not established")),
    (DENYLIST_PIN, ("2d058f46 (Langflow PR 15943", "it was matched by that record's wording",
                    "the fix was not traced to one commit")),
    (COMMANDS_PIN, ("the fix was not traced", "whether it answers either of them was not established")),
    (STORAGE_PIN, ("606c4e0b (Langflow PR 15876", "from 1.3.0", "v1.12.6 does not",
                   "9567e202, Langflow PR 15982")),
])
def test_each_rule_states_the_code_reading(rule_id: str, phrases: tuple[str, ...]) -> None:
    description = RULES[rule_id].description
    for phrase in phrases:
        assert phrase in description, (rule_id, phrase)


@pytest.mark.parametrize(("rule_id", "phrases"), [
    (DISCLOSURE_PIN, ("by the code the jq and Knowledge Base records are fixed from 1.12.7",
                      "the log record in 1.12.9 and 1.12.10", "were not checked against the code")),
    (DESTINATION_PIN, ("1.12.9 and 1.12.10, which carry c6acf282", "were not checked against the code",
                       "AAK-MCP-LANGFLOW-CVE-2026-128877-001")),
    (AUTHZ_PIN, ("was not checked against the code", "AAK-MCP-LANGFLOW-CVE-2026-128876-001",
                 "AAK-MCP-LANGFLOW-CVE-2026-128867-001")),
    (STORAGE_PIN, ("by the code it is fixed from 1.12.7 and in 1.13.0",
                   "1.12.10 are reported and, by the code, still affected")),
])
def test_each_rule_states_where_the_range_is_ibm_s(rule_id: str, phrases: tuple[str, ...]) -> None:
    limitations = RULES[rule_id].limitations
    for phrase in phrases:
        assert phrase in limitations, (rule_id, phrase)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_held_1207_langflow", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100  # the caps lifted, as the dry runs that found the held wave were
    module.MAX_OPEN_UNTRIAGED = 100
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    records = [_nvd(cve) for cve in sorted(RECORDS)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(found, key=lambda entry: entry["id"])


def test_the_watcher_files_none_of_the_sixteen(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_sixteen(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section cut out it files each record, none of them as a
    stale floor, since the rows of 2026-12-03 to 2026-12-06 already report 1.13.0."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(RECORDS)
    assert not [entry for entry in found if entry.get("title")]


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): 16 records the watcher held back, "
                      r"two since filed as #1353 and #1354, the last sixteen Langflow records")
#: The two records the watcher filed on 2026-12-07, before the section reached main; the rest
#: stay unfiled, since a record the ledger names is never filed.
ISSUES = {"CVE-2026-115549": "#1353", "CVE-2026-120078": "#1354"}
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 section for the held Langflow records is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_every_record_has_one_ledger_row(cve: str) -> None:
    score, _cwe, rule_id = RECORDS[cve]
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert row.rstrip().endswith(f"| {ISSUES.get(cve, 'not filed')} |")
    assert row.split(" | ")[1] == f"{score:g}"
    level = RULES[rule_id].severity.value.upper()
    if rule_id in JOINED:
        assert f"**Joins** `{rule_id}` ({level}), no range change" in row
    elif RULES[rule_id].cve_references[0] == cve:
        assert f"**New pin** `{rule_id}` ({level})" in row
    else:
        assert f"**On the new pin** `{rule_id}` ({level})" in row
    assert "out of scope" not in row.lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(RECORDS)


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if cve in ISSUES else "(not filed)"
    assert len([h for h in headings if cve in h and shown in h]) == 1


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The ids inside rule ids count too; every one of them is already ledgered."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {*RECORDS, "CVE-2026-120069", "CVE-2026-120601", "CVE-2026-127067", "CVE-2026-128877"}
    earlier = LEDGER.read_text(encoding="utf-8").replace(_ledger_section(), "")
    assert all(cve in earlier for cve in named - set(RECORDS))


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-07 (LABEL): 16 records the watcher held back, two since filed as #1353 and #1354, the "
        "last sixteen Langflow records of IBM's bulletin, three joined to rules of 2026-12-05, 3 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW, *JOINED}


def test_the_latency_page_reads_all_sixteen_as_shipped() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_held_1207_langflow", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert shipped[cve][0].isoformat() == "2026-12-07" and cve not in out_of_scope
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_section_sits_above_the_1348_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    batch = re.search(r"\n## 2026-12-07 \([^)]*\): #1348 to #1352, ", text)
    assert match and batch and match.start() < batch.start() < text.index("\n## 2026-12-06 ")
