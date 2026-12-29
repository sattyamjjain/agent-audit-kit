"""The federal frameworks: NIST SP 800-53 Rev. 5 (FedRAMP Moderate) and NIST SP 800-171 Rev. 2.

Teams under FedRAMP, CMMC and DFARS 252.204-7012 are judged against these two
control sets. A scan of an agent's files reads a small slice of either, so each
framework carries the whole list it is a slice of (`Scope`), and every report
prints how many of its controls are mapped against that total. The totals are
counted from the lists, never typed: 323 controls and enhancements in FedRAMP's
Rev. 5 Moderate baseline workbook, 110 requirements in NIST SP 800-171 Rev. 2.

The revision of 800-171 comes from the rules in force in December 2026, read
from their primary sources: 32 CFR 170.14(c)(3) (CMMC Level 2 is "identical to
the requirements in NIST SP 800-171 R2") and DFARS 252.204-7012 (b)(2)(i) as
Class Deviation 2026-O0025, Revision 3 prints it (names Revision 2).
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import federal_baselines as fb
from agent_audit_kit.output import frameworks as fw
from agent_audit_kit.output.compliance import FRAMEWORKS as LEGACY
from agent_audit_kit.output.compliance import _resolve_control_rules, format_results
from agent_audit_kit.output.pdf_report import _text_report
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.pins import pin_rule_ids
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
DOCS_PAGE = REPO / "docs" / "for" / "federal-contractors.md"

NIST_53 = "nist-800-53"
NIST_171 = "nist-800-171"

#: (mapped, total) for each framework. Changing a row moves the first number and
#: this test with it, on purpose: the docs page and every report state the pair.
FIGURES = {NIST_53: (11, 323), NIST_171: (8, 110)}

#: 800-171 Rev. 2 requirements per family, as chapter 3 of the publication numbers them.
FAMILY_SIZES = {
    "3.1": 22, "3.2": 3, "3.3": 9, "3.4": 9, "3.5": 11, "3.6": 3, "3.7": 6,
    "3.8": 9, "3.9": 2, "3.10": 6, "3.11": 3, "3.12": 4, "3.13": 16, "3.14": 7,
}

#: 800-171 requirement -> the 800-53 control NIST's own Appendix D maps it to (or
#: that control's enhancement); the two rows must read the same rules.
PAIRS = {
    "3.1.5": "AC-6", "3.3.1": "AU-12", "3.4.3": "CM-3", "3.4.8": "CM-7(5)",
    "3.5.2": "IA-2", "3.13.8": "SC-8(1)", "3.14.1": "SI-2", "3.14.2": "SI-3",
}


def _rows(key: str) -> dict[str, fw.ControlSpec]:
    """control id -> spec."""
    return {fw.control_id(name): spec for name, spec in fw.FRAMEWORKS[key].controls.items()}


# ---------------------------------------------------------------------------
# The lists the figures are counted from
# ---------------------------------------------------------------------------


def test_the_fedramp_moderate_list_holds_323_distinct_ids() -> None:
    ids = fb.FEDRAMP_REV5_MODERATE
    assert len(ids) == 323 and len(set(ids)) == 323
    assert all(re.fullmatch(r"[A-Z]{2}-\d+(\(\d+\))?", i) for i in ids), ids
    # Spot checks against the workbook's Moderate sheet: in, and out.
    assert {"AC-6", "IA-5(7)", "SC-8(1)", "SI-10", "CA-5", "SR-11(2)"} <= set(ids)
    assert not {"CM-14", "IA-9", "SR-4", "AC-6(3)"} & set(ids)


def test_cr26_class_c_is_moderate_less_what_it_omits() -> None:
    assert fb.FEDRAMP_REV5_CLASS_C_OMITS == ("CA-5",)
    assert set(fb.FEDRAMP_REV5_CLASS_C_OMITS) <= set(fb.FEDRAMP_REV5_MODERATE)


def test_the_800_171_r2_list_holds_110_requirements_in_14_families() -> None:
    ids = fb.NIST_SP_800_171_R2
    assert len(ids) == 110 and len(set(ids)) == 110
    assert Counter(i.rsplit(".", 1)[0] for i in ids) == FAMILY_SIZES
    for family, size in FAMILY_SIZES.items():
        assert [i for i in ids if i.rsplit(".", 1)[0] == family] == [f"{family}.{n}" for n in range(1, size + 1)]


# ---------------------------------------------------------------------------
# The framework rows
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_both_are_counted_standards_both_commands_take(key: str) -> None:
    framework = fw.FRAMEWORKS[key]
    assert framework.kind == "standard"
    assert key in fw.COMPLIANCE_CHOICES and key in fw.REPORT_CHOICES
    assert framework.scope is not None and framework.source


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_mapped_and_total_figures_are_pinned(key: str) -> None:
    framework = fw.FRAMEWORKS[key]
    assert fw.scope_counts(framework) == FIGURES[key]
    assert len(framework.controls) == FIGURES[key][0]


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_every_row_names_one_control_of_its_baseline(key: str) -> None:
    framework = fw.FRAMEWORKS[key]
    assert framework.scope is not None
    ids = [fw.control_id(name) for name in framework.controls]
    assert len(set(ids)) == len(ids), ids
    assert set(ids) <= set(framework.scope.ids), set(ids) - set(framework.scope.ids)


def test_the_scope_of_each_is_its_source_list() -> None:
    scope_53 = fw.FRAMEWORKS[NIST_53].scope
    scope_171 = fw.FRAMEWORKS[NIST_171].scope
    assert scope_53 is not None and scope_171 is not None
    assert scope_53.ids == fb.FEDRAMP_REV5_MODERATE
    assert scope_171.ids == fb.NIST_SP_800_171_R2


def test_every_800_53_row_is_in_cr26_rev5_class_c_too() -> None:
    assert not set(_rows(NIST_53)) & set(fb.FEDRAMP_REV5_CLASS_C_OMITS)


def test_paired_rows_read_the_same_rules() -> None:
    """Each 800-171 row and the 800-53 control NIST maps it to evidence one thing."""
    rows_53, rows_171 = _rows(NIST_53), _rows(NIST_171)
    assert set(PAIRS) == set(rows_171)
    for req, control in PAIRS.items():
        assert fw.rules_for_control(rows_171[req]) == fw.rules_for_control(rows_53[control]), (req, control)


def test_no_row_maps_by_category_or_asi_token() -> None:
    """A category or an ASI token pulls in every rule that carries it; these rows
    list what reads each control, so a new rule lands under Unmapped until read."""
    for key in (NIST_53, NIST_171):
        for name, spec in fw.FRAMEWORKS[key].controls.items():
            assert not spec.categories and not spec.asi, (key, name)


def test_the_sets_resolve_to_what_they_name() -> None:
    assert fw.rule_set("version-pins") == pin_rule_ids() & frozenset(RULES)
    taint = fw.rule_set("taint-flows")
    assert taint and all(r.startswith("AAK-TAINT-") for r in taint)
    # AAK-TAINT-008 counts sink kinds in a tool whether or not input reaches them:
    # a breadth-of-permission rule, not an input left unchecked.
    assert taint == frozenset(r for r in RULES if r.startswith("AAK-TAINT-")) - {"AAK-TAINT-008"}
    with pytest.raises(KeyError):
        fw.rule_set("no-such-set")


def test_findings_land_under_the_control_that_reads_them() -> None:
    pin = sorted(fw.rule_set("version-pins"))[0]
    found = [
        make_finding(pin, "package.json", "x", 1),
        make_finding("AAK-KNOWN-VULN-001", "package-lock.json", "x", 1),
        make_finding("AAK-TAINT-001", "server.py", "x", 1),
        make_finding("AAK-SECRET-001", ".mcp.json", "x", 1),
        make_finding("AAK-PQC-KEX-003", "nginx.conf", "x", 1),
        make_finding("AAK-LEGAL-002", "package.json", "x", 1),
    ]

    def hits(key: str) -> dict[str, list[str]]:
        grouped = fw.group_findings(found, key)
        return {fw.control_id(n) if n != fw.UNMAPPED else n: [f.rule_id for f in fs] for n, fs in grouped.items() if fs}

    h53 = hits(NIST_53)
    assert h53["SI-2"] == [pin, "AAK-KNOWN-VULN-001"]
    assert h53["SI-10"] == ["AAK-TAINT-001"]
    assert h53["IA-5(7)"] == ["AAK-SECRET-001"]
    # Post-quantum readiness is not SC-13 (FedRAMP's SC-13 asks for FIPS-validated
    # or NSA-approved cryptography), and licences are no 800-53 control: Unmapped.
    assert h53[fw.UNMAPPED] == ["AAK-PQC-KEX-003", "AAK-LEGAL-002"]

    h171 = hits(NIST_171)
    assert h171["3.14.1"] == [pin, "AAK-KNOWN-VULN-001"]
    # 800-171 Rev. 2 has no input-validation requirement, and 3.5.10 is stored
    # password hashes, not a credential a client keeps: both Unmapped.
    assert h171[fw.UNMAPPED] == ["AAK-TAINT-001", "AAK-SECRET-001", "AAK-PQC-KEX-003", "AAK-LEGAL-002"]


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_the_legacy_view_carries_the_rule_sets(key: str) -> None:
    for name, spec in fw.FRAMEWORKS[key].controls.items():
        assert _resolve_control_rules(LEGACY[key]["controls"][name]) == fw.rules_for_control(spec)


# ---------------------------------------------------------------------------
# What the reports and the docs say
# ---------------------------------------------------------------------------


def _figure_text(key: str) -> str:
    mapped, total = FIGURES[key]
    return f"{mapped} of the {total}"


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_the_console_states_the_slice(key: str) -> None:
    out = format_results(ScanResult(files_scanned=1), key)
    line = fw.scope_line(fw.FRAMEWORKS[key])
    assert f"  {line}" in out
    assert _figure_text(key) in line and "not judged" in line
    mapped, total = FIGURES[key]
    assert f"the other {total - mapped} " in line
    # The tally under the controls says the same, so "N/N (100%)" is not read as the framework.
    assert (f"Controls with no finding: {mapped}/{mapped} (100%) of the {mapped} mapped; "
            f"the other {total - mapped} of {total} are not judged") in out


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_the_text_report_states_the_slice(key: str) -> None:
    assert fw.scope_line(fw.FRAMEWORKS[key]) in _text_report(ScanResult(), key)


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_the_pdf_states_the_slice(key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    pytest.importorskip("reportlab")
    from reportlab.platypus import SimpleDocTemplate

    from agent_audit_kit.output.pdf_report import _build_pdf

    texts: list[str] = []
    real_build = SimpleDocTemplate.build

    def build(self: SimpleDocTemplate, story: list, *args: object, **kwargs: object) -> None:
        texts.extend(getattr(flowable, "text", "") for flowable in story)
        real_build(self, story, *args, **kwargs)

    monkeypatch.setattr(SimpleDocTemplate, "build", build)
    assert _build_pdf(ScanResult(), key, io.BytesIO()) is True
    assert any(fw.scope_line(fw.FRAMEWORKS[key]) in text for text in texts)


def test_frameworks_without_a_scope_print_no_scope_line() -> None:
    for key, framework in fw.FRAMEWORKS.items():
        if framework.scope is None:
            assert "Scope:" not in format_results(ScanResult(), key), key


def test_the_800_171_source_cites_the_revision_decision() -> None:
    framework = fw.FRAMEWORKS[NIST_171]
    assert "Rev. 2" in framework.title
    source = " ".join(framework.source.values())
    for cited in ("32 CFR 170.14(c)(3)", "252.204-7012", "2026-O0025, Revision 3", "withdrawn",
                  "https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170"):
        assert cited in source, cited


def test_the_800_53_source_names_the_baseline_and_class_c() -> None:
    framework = fw.FRAMEWORKS[NIST_53]
    assert "FedRAMP Rev. 5 Moderate" in framework.title
    source = " ".join(framework.source.values())
    for cited in ("FedRAMP_Security_Controls_Baseline.xlsx", "Class C", "CA-5", "FRC-CSF-BSL"):
        assert cited in source, cited


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_scan_and_report_take_the_key(key: str, tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--compliance", key])
    assert res.exit_code in (0, 1), res.output
    assert fw.scope_line(fw.FRAMEWORKS[key]) in res.output


def _doc_rows() -> dict[str, str]:
    """The control id in backticks opening a row's first cell -> the whole table row."""
    rows: dict[str, str] = {}
    for line in DOCS_PAGE.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\| `([^`]+)`[^|]* \|", line)
        if match:
            rows[match.group(1)] = line
    return rows


@pytest.mark.parametrize("key", [NIST_53, NIST_171])
def test_the_docs_page_states_the_figures_and_every_row(key: str) -> None:
    text = DOCS_PAGE.read_text(encoding="utf-8")
    framework = fw.FRAMEWORKS[key]
    assert framework.scope is not None
    assert f"{_figure_text(key)} {framework.scope.unit}" in text
    rows = _doc_rows()
    for control, spec in _rows(key).items():
        assert control in rows, f"{key}: no docs row for {control}"
        for rule_id in spec.rule_ids:
            assert rule_id in rows[control], (control, rule_id)
        for name in spec.rule_sets:
            assert fw.RULE_SETS[name].label in rows[control], (control, name)
