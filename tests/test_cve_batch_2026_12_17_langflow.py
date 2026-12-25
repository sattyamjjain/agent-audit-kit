"""2026-12-18, Langflow: the 43 published records of IBM's four December bulletins.

NVD published 43 records of IBM Langflow OSS on 17 Dec 2026 from four bulletins, each fixed in its
own release: 7299648 (1.0.0 through 1.13.1, fixed in 1.13.2), 7299741 (through 1.13.2, fixed in
1.13.3), 7300040 (through 1.13.3, fixed in 1.13.4) and 7300041 (through 1.13.4, fixed in 1.13.5).
Every Langflow row stopped at 1.13.1, so the watcher filed ten of them as #1474 to #1483, each a
"pin floor stale", and held the rest. One fix release, one rule (the 2026-12-16 ruling): four HIGH
rules from 1.0.0, so the ranges nest and 1.13.1 fires all four.

Fourteen more ids in the bulletins have no published record yet and are not disposed; the watcher
files each when NVD publishes it. NVD's records are saved unedited under tests/fixtures/nvd_cna, and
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
LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"

PIN_1132 = "AAK-LANGFLOW-CVE-2026-128863-001"
PIN_1133 = "AAK-LANGFLOW-CVE-2026-134532-001"
PIN_1134 = "AAK-LANGFLOW-CVE-2026-136205-001"
PIN_1135 = "AAK-LANGFLOW-CVE-2026-141292-001"

# record -> (CVSS 3.1 score, CWE in NVD's record, the rule that carries it, IBM's metric type)
RECORDS: dict[str, tuple[float, str | None, str, str]] = {
    "CVE-2026-128863": (8.8, "CWE-94", PIN_1132, "Secondary"),
    "CVE-2026-132158": (8.8, "CWE-78", PIN_1132, "Secondary"),
    "CVE-2026-132160": (8.8, "CWE-94", PIN_1132, "Secondary"),
    "CVE-2026-132162": (8.8, "CWE-94", PIN_1132, "Secondary"),
    "CVE-2026-132167": (8.8, "CWE-287", PIN_1132, "Secondary"),
    "CVE-2026-132168": (8.8, "CWE-77", PIN_1132, "Secondary"),
    "CVE-2026-132171": (8.8, "CWE-94", PIN_1132, "Primary"),
    "CVE-2026-132164": (8.6, "CWE-918", PIN_1132, "Primary"),
    "CVE-2026-132163": (8.5, "CWE-94", PIN_1132, "Secondary"),
    "CVE-2026-128873": (8.3, "CWE-918", PIN_1132, "Primary"),
    "CVE-2026-129791": (8.1, "CWE-287", PIN_1132, "Secondary"),
    "CVE-2026-132170": (8.1, "CWE-601", PIN_1132, "Secondary"),
    "CVE-2026-132193": (8.1, "CWE-287", PIN_1132, "Primary"),
    "CVE-2026-127059": (7.5, "CWE-284", PIN_1132, "Secondary"),
    "CVE-2026-132178": (7.5, "CWE-94", PIN_1132, "Secondary"),
    "CVE-2026-132174": (7.1, "CWE-200", PIN_1132, "Secondary"),
    "CVE-2026-132159": (6.5, "CWE-613", PIN_1132, "Primary"),
    "CVE-2026-127062": (6.3, "CWE-284", PIN_1132, "Secondary"),
    "CVE-2026-131649": (6.3, "CWE-78", PIN_1132, "Secondary"),
    "CVE-2026-132173": (3.1, "CWE-284", PIN_1132, "Secondary"),
    "CVE-2026-132195": (2.6, "CWE-284", PIN_1132, "Secondary"),
    "CVE-2026-134532": (8.8, "CWE-863", PIN_1133, "Secondary"),
    "CVE-2026-133425": (4.8, None, PIN_1133, "Secondary"),
    "CVE-2026-136659": (3.1, "CWE-284", PIN_1133, "Secondary"),
    "CVE-2026-136205": (8.8, "CWE-94", PIN_1134, "Secondary"),
    "CVE-2026-136634": (8.8, "CWE-94", PIN_1134, "Secondary"),
    "CVE-2026-136636": (8.8, "CWE-94", PIN_1134, "Secondary"),
    "CVE-2026-136662": (8.8, "CWE-284", PIN_1134, "Secondary"),
    "CVE-2026-136664": (8.8, "CWE-94", PIN_1134, "Secondary"),
    "CVE-2026-137608": (8.8, "CWE-94", PIN_1134, "Secondary"),
    "CVE-2026-136239": (8.3, "CWE-284", PIN_1134, "Primary"),
    "CVE-2026-140345": (8.2, "CWE-284", PIN_1134, "Secondary"),
    "CVE-2026-136661": (7.7, "CWE-522", PIN_1134, "Secondary"),
    "CVE-2026-136646": (7.5, "CWE-284", PIN_1134, "Primary"),
    "CVE-2026-135900": (7.4, "CWE-287", PIN_1134, "Primary"),
    "CVE-2026-136176": (7.1, "CWE-522", PIN_1134, "Secondary"),
    "CVE-2026-136203": (6.5, "CWE-200", PIN_1134, "Secondary"),
    "CVE-2026-136645": (6.5, "CWE-284", PIN_1134, "Secondary"),
    "CVE-2026-137605": (4.3, "CWE-918", PIN_1134, "Secondary"),
    "CVE-2026-141292": (7.5, "CWE-400", PIN_1135, "Secondary"),
    "CVE-2026-141278": (7.1, "CWE-200", PIN_1135, "Secondary"),
    "CVE-2026-141284": (7.1, "CWE-94", PIN_1135, "Secondary"),
    "CVE-2026-141272": (6.5, "CWE-409", PIN_1135, "Primary"),
}

# rule -> (fix release, IBM's last affected release, bulletin, OWASP Agentic ids, Adversa id, AICM tags)
NEW: dict[str, tuple[tuple[int, int, int], str, str, list[str], str, list[str]]] = {
    PIN_1132: ((1, 13, 2), "1.13.1", "7299648", ["ASI01", "ASI03", "ASI04", "ASI05"], "ADV-INJECT-05",
               ["AIS-07", "IAM-01", "DSP-17", "STA-08"]),
    PIN_1133: ((1, 13, 3), "1.13.2", "7299741", ["ASI03", "ASI04", "ASI05"], "ADV-AUTH-01",
               ["AIS-07", "IAM-01", "STA-08"]),
    PIN_1134: ((1, 13, 4), "1.13.3", "7300040", ["ASI03", "ASI04", "ASI05"], "ADV-INJECT-05",
               ["AIS-07", "IAM-01", "IAM-02", "DSP-17", "STA-08"]),
    PIN_1135: ((1, 13, 5), "1.13.4", "7300041", ["ASI04", "ASI05"], "ADV-SUPPLY-04",
               ["AIS-07", "BCR-01", "DSP-17", "STA-08"]),
}

#: The ten records the watcher filed on 2026-12-18, each titled "pin floor stale".
ISSUES = {"CVE-2026-128863": "#1474", "CVE-2026-132158": "#1475", "CVE-2026-132160": "#1476",
          "CVE-2026-132162": "#1477", "CVE-2026-132167": "#1478", "CVE-2026-132168": "#1479",
          "CVE-2026-132171": "#1480", "CVE-2026-134532": "#1481", "CVE-2026-136205": "#1482",
          "CVE-2026-136634": "#1483"}

#: The bulletins' ids with no record on NVD or CVE.org on 2026-12-18 (reserved). Not disposed: a
#: ledger that named one would stop the watcher filing it once NVD publishes it.
RESERVED = ("CVE-2026-129790", "CVE-2026-132161", "CVE-2026-132169", "CVE-2026-132175", "CVE-2026-132176",
            "CVE-2026-136208", "CVE-2026-136200", "CVE-2026-136201", "CVE-2026-136660", "CVE-2026-136670",
            "CVE-2026-137595", "CVE-2026-141279", "CVE-2026-141280", "CVE-2026-141290")


def _fix_label(rule_id: str) -> str:
    fix, _last, bulletin, *_rest = NEW[rule_id]
    return f"{'.'.join(map(str, fix))} (IBM bulletin {bulletin})"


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
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    return Severity.MEDIUM if score >= 4.0 else Severity.LOW


def _highest(*levels: Severity) -> Severity:
    """The most severe of these levels (`Severity` lists CRITICAL first)."""
    return min(levels, key=list(Severity).index)


def _mine(rule_id: str) -> list[str]:
    return [cve for cve, (_s, _w, rule, _t) in RECORDS.items() if rule == rule_id]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_saved_records(cve: str) -> None:
    record = _nvd(cve)["cve"]
    last = NEW[RECORDS[cve][2]][1]
    assert record["id"] == cve and record["sourceIdentifier"] == "psirt@us.ibm.com"
    assert record["published"].startswith("2026-12-17T18:1")
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(f"IBM Langflow OSS 1.0.0 through {last} ")


@pytest.mark.parametrize(("cve", "phrase"), [
    ("CVE-2026-132162", "hostile instructions in the Assistant process content"),
    ("CVE-2026-132167", "improper authentication in the automatic login endpoint"),
    ("CVE-2026-132168", "improper privilege management in the custom component endpoints"),
    ("CVE-2026-132171", "resulting from an AST sandbox bypass"),
    ("CVE-2026-132160", "improper enforcement of security restrictions in the webhook endpoint"),
    ("CVE-2026-132170", "improper validation of the X-Forwarded-Prefix header"),
    ("CVE-2026-132193", "missing authentication on webhook endpoints"),
    ("CVE-2026-131649", "parser differential between input validation routines and the command execution shell"),
    ("CVE-2026-133425", "does not invalidate a session after a logout"),
    ("CVE-2026-136634", "loading of native libraries via the Kafka client configuration"),
    ("CVE-2026-136636", "incomplete blocklist in the code security scanner"),
    ("CVE-2026-137608", "standard library functions that resolve names to live modules"),
    ("CVE-2026-141272", "improper handling of highly compressed data"),
])
def test_the_rules_words_are_the_records(cve: str, phrase: str) -> None:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    assert phrase in text


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_scores_and_weaknesses(cve: str) -> None:
    score, cwe, _rule, kind = RECORDS[cve]
    record = _nvd(cve)["cve"]
    (metric,) = record["metrics"]["cvssMetricV31"]
    assert metric["source"] == "psirt@us.ibm.com" and metric["type"] == kind
    data = metric["cvssData"]
    assert data["baseScore"] == score and Severity(data["baseSeverity"].lower()) is _level(score)
    assert [w["description"][0]["value"] for w in record.get("weaknesses", [])] == ([cwe] if cwe else [])


def test_nine_records_carry_ibm_s_score_as_primary() -> None:
    assert sum(kind == "Primary" for *_rest, kind in RECORDS.values()) == 9


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_records_name_their_bulletin(cve: str) -> None:
    rule_id = RECORDS[cve][2]
    _fix, last, bulletin, *_rest = NEW[rule_id]
    record = _nvd(cve)["cve"]
    assert [r["url"] for r in record["references"]] == [f"https://www.ibm.com/support/pages/node/{bulletin}"]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("IBM", "Langflow OSS")
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": last, "versionType": "semver",
                                 "status": "affected"}]
    assert "packageURL" not in data


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_records_map_to_pypi_through_the_package_map(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == [("PyPI", "langflow", "map")]
    (entry,) = _entries(cve)
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": NEW[RECORDS[cve][2]][1]}]


# ---- one fix release, one rule --------------------------------------------------------------


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [RECORDS[cve][2]]


@pytest.mark.parametrize(("rule_id", "count"), [(PIN_1132, 21), (PIN_1133, 3), (PIN_1134, 15), (PIN_1135, 4)])
def test_each_bulletin_s_published_records_share_its_rule(rule_id: str, count: int) -> None:
    assert len(_mine(rule_id)) == count
    assert sorted(RULES[rule_id].cve_references) == sorted(_mine(rule_id))


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_each_rule_is_at_the_level_of_its_highest_record(rule_id: str) -> None:
    """A MEDIUM or LOW record on a HIGH rule is reported at HIGH, and the rule says so."""
    rule = RULES[rule_id]
    mine = _mine(rule_id)
    assert rule.severity is Severity.HIGH is _highest(*(_level(RECORDS[cve][0]) for cve in mine))
    for cve in mine:
        level = _level(RECORDS[cve][0])
        if level is not rule.severity:
            assert cve in rule.limitations, (rule_id, cve)
            assert f"{level.value.upper()} in IBM's records" in rule.limitations, (rule_id, cve)


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_new_rule_metadata(rule_id: str) -> None:
    fix, last, bulletin, agentic, adversa, aicm = NEW[rule_id]
    shown = ".".join(map(str, fix))
    rule = RULES[rule_id]
    assert rule.cve_references[0] == rule_id[len("AAK-LANGFLOW-"):-len("-001")]
    assert rule.severity is Severity.HIGH
    assert rule.owasp_mcp_references == [] and not rule_id.startswith("AAK-MCP-")
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert rule.aicm_references == aicm
    assert rule.title.startswith(f"Langflow from 1.0.0 below {shown}: ") and bulletin in rule.title
    assert f"IBM bulletin {bulletin} (" in rule.description
    assert f"1.0.0 through {last}, fixed in {shown})" in rule.description
    assert "IBM names no commit" in rule.description
    assert rule.remediation.startswith(f"Upgrade `langflow` to {shown} or later and pin it")
    assert "1.14.1 was the newest on 2026-12-18" in rule.remediation
    assert "`latest` was 1.14.1 on 2026-12-18" in rule.limitations
    assert "no 1.12.x release follows 1.12.10" in rule.limitations
    assert "was not checked against the code" in rule.limitations
    assert "IBM's records name no MCP surface" in rule.limitations
    assert rule_id in PIN_TABLE_FIXABLE


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_each_rule_names_its_siblings(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    for other in NEW:
        if other != rule_id:
            assert other in limitations, (rule_id, other)


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations
    assert "`langflow-base`, `lfx` and the `langflowai/langflow` image are not read" in limitations


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg,
                 p.no_release, p.records, p.fix_label))
    assert rows == {rule_id: [(("langflow",), NEW[rule_id][0], (1, 0, 0), (), True, "py", None, False, (),
                               _fix_label(rule_id))] for rule_id in NEW}
    rows_old = {(p.rule_id, p.names): (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows_old[(LF_OLD, ("langflow",))] == ((1, 13, 0), (1, 0, 0))


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    fix, last, *_rest = NEW[rule_id]
    fixture = CVES / f"cve-2026-{rule_id.split('-')[4]}-langflow"
    assert (fixture / "vulnerable" / "requirements.txt").read_text() == f"langflow=={last}\n"
    assert (fixture / "negative" / "requirements.txt").read_text() == f"langflow=={'.'.join(map(str, fix))}\n"
    vulnerable = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number == 1
    assert vulnerable[0].severity is Severity.HIGH
    assert vulnerable[0].cve_references == RULES[rule_id].cve_references
    assert rule_id not in _rule_ids(fixture / "negative")


# ---- what the pins report -------------------------------------------------------------------

_ALL = (PIN_1132, PIN_1133, PIN_1134, PIN_1135)


@pytest.mark.parametrize(("line", "fired", "old"), [
    ("langflow==0.6.12", (), False),          # below IBM's range
    ("langflow==1.0.0", _ALL, True),          # IBM's lower bound
    ("langflow==1.12.10", _ALL, True),        # the last 1.12.x; no backport follows it
    ("langflow==1.13.0", _ALL, False),        # past the CRITICAL row
    ("langflow==1.13.1.dev0", _ALL, False),   # a 1.13.1 pre-release reads as 1.13.1
    ("langflow==1.13.1", _ALL, False),        # the order's first case: all four
    ("langflow==1.13.2rc0", _ALL[1:], False),  # a 1.13.2 release candidate reads as 1.13.2
    ("langflow==1.13.2", _ALL[1:], False),
    ("langflow==1.13.3rc0", _ALL[2:], False),
    ("langflow==1.13.3", _ALL[2:], False),
    ("langflow==1.13.4", _ALL[3:], False),    # the order's second case: the 1.13.5 rule alone
    ("langflow==1.13.5rc1", (), False),
    ("langflow==1.13.5", (), False),          # the last fix release
    ("langflow==1.14.0", (), False),
    ("langflow==1.14.1", (), False),          # `latest` on 2026-12-18
    ("langflow", (), True),                   # the rows need a version
    ("langflow>=1.13,<1.14", _ALL, False),
    ("langflow>=1.13.4", _ALL[3:], False),
    ("langflow>=1.13.5", (), False),
])
def test_langflow_requirements(tmp_path: Path, line: str, fired: tuple[str, ...], old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert {rule_id: rule_id in found for rule_id in _ALL} == {rule_id: rule_id in fired for rule_id in _ALL}
    assert (LF_OLD in found) is old
    assert all(found.count(rule_id) == 1 for rule_id in fired)


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert set(_pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.4"))) & set(NEW) == {PIN_1135}
    assert not set(NEW) & set(_pin_ids(_mcp(tmp_path / "b", "uvx", "langflow")))
    assert not set(NEW) & set(_pin_ids(_mcp(tmp_path / "c", "uvx", "langflow@1.13.5")))
    assert set(NEW) <= set(_pin_ids(_uv_lock(tmp_path / "d", "langflow", "1.12.10")))
    assert set(_pin_ids(_uv_lock(tmp_path / "e", "langflow", "1.13.2"))) & set(NEW) == {PIN_1133, PIN_1134, PIN_1135}
    assert not set(NEW) & set(_pin_ids(_uv_lock(tmp_path / "f", "langflow", "1.14.1")))
    assert not set(NEW) & set(_pin_ids(_requirements(tmp_path / "g", "langflow-base==1.13.1")))
    assert not set(NEW) & set(_pin_ids(_requirements(tmp_path / "h", "lfx==1.13.1")))
    assert not set(NEW) & set(_pin_ids(_write(tmp_path / "i", "package.json",
                                              '{"dependencies": {"langflow": "1.13.1"}}\n')))


@pytest.mark.parametrize(("version", "fired"), [
    ("0.6.12", ()),
    ("1.0.0", _ALL),
    ("1.12.10", _ALL),
    ("1.13.1", _ALL),
    ("1.13.3", _ALL[2:]),
    ("1.13.4", _ALL[3:]),
    ("1.13.5", ()),
])
def test_langflow_beside_the_advisory_feed(tmp_path: Path, version: str, fired: tuple[str, ...]) -> None:
    """After `aak update` the feed holds all 43; each rule naming them stands it down."""
    _cache(*RECORDS)
    findings = run_scan(_uv_lock(tmp_path, "langflow", version)).findings
    assert set(_ALL) & {f.rule_id for f in findings} == set(fired)
    assert not set(_fed(findings)) & set(RECORDS)


def test_the_feed_reports_each_record_at_its_own_level_where_no_pin_does(tmp_path: Path) -> None:
    """The stand-down is what keeps the feed quiet above; with the rows off it reports all 43 at their own
    level, and the three LOW ones at MEDIUM, the feed's floor."""
    _cache(*RECORDS)
    findings = run_scan(_uv_lock(tmp_path, "langflow", "1.13.1"), exclude_rules=list(NEW)).findings
    fed = {cve: level for cve, level in _fed(findings).items() if cve in RECORDS}
    expected = {cve: _highest(_level(score), Severity.MEDIUM)
                for cve, (score, *_rest) in RECORDS.items()}
    assert fed == expected
    assert sorted(cve for cve, (score, *_rest) in RECORDS.items() if _level(score) is Severity.LOW) == [
        "CVE-2026-132173", "CVE-2026-132195", "CVE-2026-136659"]


def test_before_these_rules_1_13_1_to_1_13_4_got_no_finding(tmp_path: Path) -> None:
    """The CHANGELOG's claim, on the shipped feed: with the four rules off, nothing reports them."""
    for version in ("1.13.1", "1.13.4"):
        root = _requirements(tmp_path / version, f"langflow=={version}")
        assert run_scan(root, exclude_rules=list(NEW)).findings == []


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_1218_langflow", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100  # the caps lifted, as the dry runs that found the held records were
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


def test_the_watcher_files_none_of_the_43(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_43_and_none_as_a_stale_floor(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section cut out it files each record, and with the four
    rows in place none of them reads "pin floor stale", as the ten filed issues did before."""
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
_HEADING = re.compile(r"\n## 2026-12-18 \((?:unreleased|v\d+\.\d+\.\d+)\): 43 Langflow records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-18 section for the Langflow records is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize("cve", sorted(RECORDS))
def test_every_record_has_one_ledger_row(cve: str) -> None:
    score, _cwe, rule_id, _kind = RECORDS[cve]
    fix = ".".join(map(str, NEW[rule_id][0]))
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert row.rstrip().endswith(f"| {ISSUES.get(cve, 'not filed')} |")
    assert row.split(" | ")[1] == f"{score:g}"
    if RULES[rule_id].cve_references[0] == cve:
        assert f"**New pin** `{rule_id}` (HIGH): 1.0.0 up to {NEW[rule_id][1]}, IBM's range" in row
    else:
        assert f"**On the new pin** `{rule_id}` (HIGH)" in row
    assert f"fixed in {fix} (IBM bulletin {NEW[rule_id][2]})" in row
    assert "out of scope" not in row.lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(RECORDS)


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue."""
    assert set(_IDS.findall(_ledger_section())) == set(RECORDS)


def test_no_reserved_id_is_disposed_anywhere() -> None:
    """The fourteen ids with no record yet are filed by the watcher once NVD publishes them."""
    ledger = LEDGER.read_text(encoding="utf-8")
    pins = (REPO / "agent_audit_kit" / "scanners" / "mcp_cve_pins_2026_07.py").read_text(encoding="utf-8")
    for cve in RESERVED:
        assert cve not in ledger and cve not in pins and not _names_cve(cve), cve
        assert not any(cve in rule.description or cve in rule.limitations for rule in RULES.values()), cve
    assert "Fourteen more ids are not disposed" in _ledger_section()


def test_no_closing_word_before_an_issue_number() -> None:
    assert not re.search(r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#\d", _ledger_section())


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-18 (LABEL): 43 Langflow records, 10 filed as #1474 to #1483 and 33 the watcher has not "
        "filed, 43 pinned by new rules, 4 new rules")
    assert len(ISSUES) == 10 and len(RECORDS) - len(ISSUES) == 33
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == set(NEW)


def test_the_section_records_the_two_bulletin_differences() -> None:
    section = re.sub(r"\s+", " ", _ledger_section())
    assert "CVE-2026-132160's vector ending `A:HLa` where NVD's record has `A:H`" in section
    assert "NVD's record of CVE-2026-133425 carries no weakness where the bulletin gives CWE-1464" in section


def test_the_latency_page_reads_all_43_as_shipped() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_1218_langflow", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert shipped[cve][0].isoformat() == "2026-12-18" and cve not in out_of_scope
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_section_sits_above_the_2026_12_17_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-17 ")
    dates = _DATED.findall(text[:match.start() + 1] + text[match.start():])
    assert dates == sorted(dates, reverse=True)
