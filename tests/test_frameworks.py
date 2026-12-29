"""One compliance framework table for `aak scan --compliance` and `aak report --framework`.

The two commands read two tables: the console report keyed eight frameworks to
ASI tokens and rule ids, the PDF keyed fourteen to finding categories, and the
seven frameworks in both put the same finding under different controls. These
tests hold both reports to `output/frameworks.py`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.models import Category, Finding, ScanResult
from agent_audit_kit.output import frameworks as fw
from agent_audit_kit.output.compliance import FRAMEWORKS as LEGACY
from agent_audit_kit.output.compliance import _resolve_control_rules, format_results
from agent_audit_kit.output.pdf_report import _text_report
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding


def _one_rule_per_category() -> list[Finding]:
    """The first registry rule of every category, plus every rule that carries no
    ASI token, so the ASI-mapped frameworks see findings they cannot map."""
    picked: dict[str, str] = {}
    for rule_id in sorted(RULES):
        picked.setdefault(RULES[rule_id].category.value, rule_id)
    no_asi = sorted(r for r in RULES if not RULES[r].owasp_agentic_references)[:5]
    return [make_finding(rule_id, "x.json", "e", 1) for rule_id in sorted(set(picked.values()) | set(no_asi))]


def _result(findings: list[Finding]) -> ScanResult:
    return ScanResult(findings=findings, files_scanned=1, rules_evaluated=len(RULES))


def _console_counts(out: str, framework: fw.Framework) -> dict[str, int]:
    """control -> findings, read off the console report's FAIL lines and its
    Unmapped block; controls that pass are left out."""
    lines = out.splitlines()
    counts: dict[str, int] = {}
    for i, line in enumerate(lines):
        if line.startswith("  ") and line[2:] in framework.controls:
            match = re.search(r"FAIL \((\d+) finding", lines[i + 1])
            if match:
                counts[line[2:]] = int(match.group(1))
    unmapped = re.search(r"^  Unmapped \(.*\)\n    Findings: (\d+)", out, re.M)
    assert unmapped, "the console report lost its Unmapped block"
    if int(unmapped.group(1)):
        counts[fw.UNMAPPED] = int(unmapped.group(1))
    return counts


def _text_counts(text: str) -> dict[str, int]:
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"^\[(.+)\]  \((\d+) findings?\)$", text, re.M)
    }


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


def test_nineteen_frameworks_eighteen_counted() -> None:
    assert len(fw.FRAMEWORKS) == 19
    assert [k for k, f in fw.FRAMEWORKS.items() if f.kind == "conformance"] == ["mcp-2026-roadmap"]
    assert fw.FRAMEWORK_COUNT == sum(1 for f in fw.FRAMEWORKS.values() if f.kind != "conformance")


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_entry_is_well_formed(key: str) -> None:
    framework = fw.FRAMEWORKS[key]
    assert framework.key == key
    assert framework.title
    assert framework.kind in fw.KINDS
    assert framework.controls
    assert fw.UNMAPPED not in framework.controls
    categories = {c.value for c in Category}
    carried = {a for rule in RULES.values() for a in rule.owasp_agentic_references}
    for name, spec in framework.controls.items():
        assert spec.asi or spec.rule_ids or spec.categories or spec.rule_sets, f"{key}: {name} maps nothing"
        assert set(spec.rule_sets) <= set(fw.RULE_SETS), (key, name, spec.rule_sets)
        assert set(spec.categories) <= categories, (key, name, spec.categories)
        assert set(spec.rule_ids) <= set(RULES), (key, name, set(spec.rule_ids) - set(RULES))
        assert set(spec.asi) <= carried, (key, name, set(spec.asi) - carried)
        assert fw.rules_for_control(spec), f"{key}: {name} resolves to no rule"


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_every_category_maps_somewhere_or_is_unmapped_by_design(key: str) -> None:
    """A category no control reaches is named in `unmapped_categories`, and a
    named one really is unreached, so the list cannot go stale either way."""
    framework = fw.FRAMEWORKS[key]
    reached = {
        rule.category.value
        for rule_id, rule in RULES.items()
        if any(
            spec.covers(rule_id, rule.category.value, rule.owasp_agentic_references)
            for spec in framework.controls.values()
        )
    }
    unreached = {c.value for c in Category} - reached
    assert unreached == set(framework.unmapped_categories), (
        f"{key}: categories no control reaches {sorted(unreached)}, "
        f"declared {sorted(framework.unmapped_categories)}"
    )


def test_choice_lists_come_from_the_table() -> None:
    assert fw.COMPLIANCE_CHOICES == tuple(sorted(fw.FRAMEWORKS)) + ("aicm",)
    assert fw.REPORT_CHOICES == tuple(sorted(fw.FRAMEWORKS)) + ("standards-crosswalk",)


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_legacy_view_resolves_like_the_table(key: str) -> None:
    """`compliance.FRAMEWORKS` stays for one release, in its old shape, and its
    controls resolve to the rules the table's do."""
    legacy = LEGACY[key]
    framework = fw.FRAMEWORKS[key]
    assert legacy["name"] == framework.title
    assert list(legacy["controls"]) == list(framework.controls)
    for name, spec in framework.controls.items():
        assert _resolve_control_rules(legacy["controls"][name]) == fw.rules_for_control(spec)
    assert legacy.get("source", {}) == framework.source


# ---------------------------------------------------------------------------
# One grouping in both reports
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_console_and_text_report_group_findings_alike(key: str) -> None:
    result = _result(_one_rule_per_category())
    console = _console_counts(format_results(result, key), fw.FRAMEWORKS[key])
    text = _text_counts(_text_report(result, key))
    assert console == text
    assert console, f"{key}: no finding reached any control or Unmapped"


def test_a_finding_no_control_covers_is_listed_as_unmapped_in_both() -> None:
    finding = make_finding("AAK-ADMT-001", "x.md", "e", 1)
    assert finding.category.value in fw.FRAMEWORKS["soc2"].unmapped_categories
    result = _result([finding])
    console = format_results(result, "soc2")
    assert "Controls with no finding: 7/7 (100%)" in console
    assert "Findings: 1 from 1 rule(s) (AAK-ADMT-001)" in console
    assert "[Unmapped]  (1 finding)" in _text_report(result, "soc2")


def test_a_finding_that_evidences_several_controls_is_listed_under_each() -> None:
    rule_id = next(r for r in sorted(RULES) if "ASI05" in RULES[r].owasp_agentic_references)
    grouped = fw.group_findings([make_finding(rule_id, "x.json", "e", 1)], "eu-ai-act")
    under = [name for name, findings in grouped.items() if findings]
    assert "Art. 9 - Risk Management" in under
    assert "Art. 15 - Robustness & Security" in under
    assert fw.UNMAPPED not in under


def test_category_mapped_framework_groups_by_category() -> None:
    finding = make_finding("AAK-A2A-001", "agent.json", "e", 1)
    grouped = fw.group_findings([finding], "india-dpdp")
    expected = fw.category_controls("india-dpdp")["a2a-protocol"]
    assert [n for n, fs in grouped.items() if fs] == [expected]


def test_console_reports_the_highest_severity_of_a_failing_control() -> None:
    """The console used to take the max of each severity's position in a
    CRITICAL-first list, so it printed the lowest severity present."""
    asi05 = sorted(r for r in RULES if "ASI05" in RULES[r].owasp_agentic_references)
    critical = next(r for r in asi05 if RULES[r].severity.value == "critical")
    low = next(r for r in asi05 if RULES[r].severity.value in ("low", "info"))
    result = _result([make_finding(critical, "a", "e", 1), make_finding(low, "b", "e", 1)])
    out = format_results(result, "eu-ai-act")
    assert "FAIL (2 finding(s), highest: critical)" in out


def test_unknown_key_puts_every_finding_under_unmapped() -> None:
    finding = make_finding("AAK-A2A-001", "x", "e", 1)
    grouped = fw.group_findings([finding], "no-such-framework")
    assert grouped == {fw.UNMAPPED: [finding]}


# ---------------------------------------------------------------------------
# Both commands take every key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_scan_compliance_takes_every_key(key: str, tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--compliance", key])
    assert res.exit_code in (0, 1), res.output
    assert fw.FRAMEWORKS[key].title in res.output
    assert "Controls with no finding:" in res.output


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_report_framework_takes_every_key(key: str, tmp_path: Path) -> None:
    out = tmp_path / "report.txt"
    project = tmp_path / "project"
    project.mkdir()
    res = CliRunner().invoke(
        cli, ["report", str(project), "--framework", key, "--format", "text", "--output", str(out)]
    )
    assert res.exit_code == 0, res.output
    assert fw.FRAMEWORKS[key].title in out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "command",
    [["scan", ".", "--compliance", "standards-crosswalk"], ["report", ".", "--framework", "aicm"]],
)
def test_each_command_keeps_its_own_extra_mode(command: list[str]) -> None:
    """`aicm` (CSV) is scan-only and `standards-crosswalk` report-only."""
    res = CliRunner().invoke(cli, command)
    assert res.exit_code == 2
    assert "Invalid value" in res.output


# ---------------------------------------------------------------------------
# What each law says, held to the text it was read from on 29 December 2026
# ---------------------------------------------------------------------------

#: The rows and the clauses listed apart, by their official numbers.
_READ_FROM_THE_TEXT = {
    # Act No. 22 of 2023, section 8: (2) processors, (3) accuracy, (5) safeguards, (6) breach, (7) erasure.
    "india-dpdp": ["s.8(5) Reasonable security safeguards", "s.5 and s.6 Notice and consent",
                   "s.8(2) Engaging a Data Processor", "s.8(3) Completeness, accuracy", "s.8(6) Intimation of a",
                   "s.8(7) Erasure"],
    # HB351 Enrolled: 5 consumer rights, 7(a)(2) security, 7(c) sale, 7(d) notice, 8 processors.
    "alabama-dppa": ["Section 7(a)(2) Data security", "Section 7(c) Disclosing sale", "Section 7(d) Privacy notice",
                     "Section 5 Answering consumer requests", "Section 7(b)(2) Consent", "Section 8 Contracts"],
    # Regulation (EU) 2024/1689: (a) evaluation, (b) risks, (c) incidents, (d) cybersecurity.
    "eu-ai-act-art55": ["Art. 55(1)(d) Cybersecurity", "Art. 55(1)(a) Model evaluation, including adversarial",
                        "Art. 55(1)(b) Assessing", "Art. 55(1)(c) Tracking, documenting and reporting serious"],
    "singapore-agentic": ["2.1 Assess and bound the risks upfront", "2.2 Make humans meaningfully accountable",
                          "2.3 Implement technical controls and processes", "2.4 Enable end-user responsibility"],
    # NIST's AI RMF to ISO/IEC 42001 crosswalk.
    "iso42001": ["A.6.2.5 — AI system deployment", "A.6.2.6 — AI system operation and monitoring",
                 "A.6.2.8 — AI system recording of event logs", "A.7.4 — Quality of data for AI systems",
                 "A.10.3 — Suppliers", "Clauses 6.1.2 and 8.2 AI risk assessment",
                 "Clauses 6.1.3 and 8.3 AI risk treatment", "Clauses 6.1.4 and 8.4 AI system impact assessment"],
}


@pytest.mark.parametrize("key", sorted(_READ_FROM_THE_TEXT))
def test_clause_numbers_are_the_ones_in_the_official_text(key: str) -> None:
    framework = fw.FRAMEWORKS[key]
    names = [*framework.controls, *(clause for clause, _ in framework.not_evidenced)]
    assert len(names) == len(_READ_FROM_THE_TEXT[key])
    for name, expected in zip(names, _READ_FROM_THE_TEXT[key]):
        assert name.startswith(expected), (key, name)
    assert framework.source["url"].startswith("https://") and framework.source["checked"]


_LAWS_WITH_DATES = ("eu-ai-act", "eu-ai-act-art50", "eu-ai-act-art55", "india-dpdp", "alabama-dppa",
                    "tennessee-sb1580", "colorado-admt")


@pytest.mark.parametrize("key", _LAWS_WITH_DATES)
def test_every_law_says_whom_it_binds_and_from_when(key: str) -> None:
    result = _result([])
    for text in (format_results(result, key), _text_report(result, key)):
        assert "Applies to: " in text and "In force from: " in text and "Text last checked: " in text


@pytest.mark.parametrize("key", fw.FRAMEWORK_KEYS)
def test_every_report_says_it_is_not_a_finding_of_compliance(key: str) -> None:
    result = _result([])
    for text in (format_results(result, key), _text_report(result, key)):
        assert fw.LIMITS_NOTE in text
        assert "PASS" not in text


def test_a_leaked_key_is_filed_only_under_duties_it_bears_on() -> None:
    finding = make_finding("AAK-SECRET-001", "x.py", "e", 1)
    for key in ("tennessee-sb1580", "colorado-admt", "eu-ai-act-art50"):
        assert [n for n, fs in fw.group_findings([finding], key).items() if fs] == [fw.UNMAPPED]
    assert [n for n, fs in fw.group_findings([finding], "iso27001").items() if fs][-1] == (
        "A.8.12 - Data Leakage Prevention"
    )
