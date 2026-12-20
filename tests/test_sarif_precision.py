"""SARIF's `precision` is claimed only where a benchmark measured the rule, and help says what the rule misses.

GitHub orders code-scanning results by level and precision (its SARIF reference:
`very-high`, `high`, `medium` or `low`, optional). Every descriptor used to say
`high`, held rules included, though most rules were never measured. Now a rule
claims a level only from its own published count (`rules/precision.py`), and each
descriptor's help carries the rule's documented limitations, which only its page
had.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.sarif import _rule_to_sarif, format_results
from agent_audit_kit.rules import gating, precision
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent


def _measured_in_sources() -> dict[str, tuple[int, int, str]]:
    """Every per-rule count the three per-rule precision pages publish: (TP, adjudicated, source)."""
    counts: dict[str, tuple[int, int, str]] = {}
    real = "benchmarks/neutral/real_configs/results.json"
    for rule_id, row in json.loads((REPO / real).read_text(encoding="utf-8"))["precision"]["by_rule"].items():
        counts[rule_id] = (row["true_positive"], row["rows"], real)
    settings = "benchmarks/settings_helpers/verdicts.json"
    tally: Counter[tuple[str, bool]] = Counter()
    for verdict in json.loads((REPO / settings).read_text(encoding="utf-8"))["verdicts"]:
        tally[(verdict["rule_id"], verdict["verdict"] == "true_positive")] += 1
    for rule_id in {rid for rid, _ in tally}:
        adjudicated = tally[(rule_id, True)] + tally[(rule_id, False)]
        if adjudicated > counts.get(rule_id, (0, 0, ""))[1]:
            counts[rule_id] = (tally[(rule_id, True)], adjudicated, settings)
    pq = "benchmarks/pq_readiness/results.json"
    for rule_id, row in json.loads((REPO / pq).read_text(encoding="utf-8"))["rules"].items():
        counts[rule_id] = (row["true_positive"], row["hits"], pq)
    return counts


def test_every_row_is_the_count_its_source_publishes() -> None:
    published = _measured_in_sources()
    for rule_id, row in precision.MEASURED.items():
        assert published[rule_id] == (row.true_positives, row.adjudicated, row.source), rule_id


def test_every_rule_measured_on_enough_findings_has_a_row() -> None:
    """A re-run that brings a rule to the minimum fails here until the table follows."""
    published = _measured_in_sources()
    enough = {rid for rid, (_, n, _) in published.items() if n >= precision.MIN_ADJUDICATED and rid in RULES}
    assert enough == set(precision.MEASURED)


@pytest.mark.parametrize(
    "rule_id, expected",
    [
        ("AAK-PQC-KEX-001", "high"),  # 30 of 30
        ("AAK-PERM-AUTOAPPROVE-001", "high"),  # 13 of 14, 92.9%
        ("AAK-MCP-003", "low"),  # 13 of 31, 41.9%, held
        ("AAK-PQC-KEX-004", None),  # 9 of 9: too few to say
        ("AAK-SETTINGS-HELPER-002", None),  # 0 of 1: too few to say, held
        ("AAK-MCP-005", None),  # never measured
        ("AAK-AGENT-001", None),  # never measured, held
    ],
)
def test_the_descriptor_claims_only_what_was_measured(rule_id: str, expected: str | None) -> None:
    assert precision.sarif_precision(rule_id) == expected
    assert _rule_to_sarif(rule_id, 0)["properties"].get("precision") == expected


def test_no_held_rule_claims_high_and_most_rules_claim_nothing() -> None:
    levels = {rid: _rule_to_sarif(rid, 0)["properties"].get("precision") for rid in RULES}
    assert not [rid for rid in gating.NOT_GATING if levels.get(rid) in ("high", "very-high")]
    assert {rid for rid, level in levels.items() if level} == set(precision.MEASURED)


def test_a_held_rule_measured_over_the_bar_still_claims_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    # Its hold lifts in the change that publishes the number; until then it claims no level.
    monkeypatch.setattr(gating, "NOT_GATING", gating.NOT_GATING | {"AAK-PQC-KEX-001"})
    assert precision.sarif_precision("AAK-PQC-KEX-001") is None


def test_the_bar_and_the_minimum_decide(monkeypatch: pytest.MonkeyPatch) -> None:
    row = precision.Measured
    monkeypatch.setitem(precision.MEASURED, "AAK-MCP-005", row(8, 10, "x"))
    assert precision.sarif_precision("AAK-MCP-005") == "high"  # exactly 80% on exactly 10
    monkeypatch.setitem(precision.MEASURED, "AAK-MCP-005", row(7, 10, "x"))
    assert precision.sarif_precision("AAK-MCP-005") == "low"
    monkeypatch.setitem(precision.MEASURED, "AAK-MCP-005", row(9, 9, "x"))
    assert precision.sarif_precision("AAK-MCP-005") is None


def test_an_unknown_rule_claims_no_precision() -> None:
    assert _rule_to_sarif("AAK-NOT-A-RULE-999", 0) == {"id": "AAK-NOT-A-RULE-999", "shortDescription": {"text": "AAK-NOT-A-RULE-999"}}


# ---- limitations in help ------------------------------------------------------------------------


def test_help_carries_the_rules_limitations() -> None:
    rule = RULES["AAK-MCP-003"]
    assert rule.limitations
    descriptor = _rule_to_sarif("AAK-MCP-003", 0)
    assert f"Limitations: {rule.limitations.strip()}" in descriptor["help"]["text"]
    assert f"**Limitations:** {rule.limitations.strip()}" in descriptor["help"]["markdown"]
    # After the remediation, before the references.
    text = descriptor["help"]["text"]
    assert text.index(rule.remediation) < text.index("Limitations:") < text.index("References:")


def test_every_rule_with_limitations_carries_them_and_none_invents_them() -> None:
    for rule_id, rule in RULES.items():
        text = _rule_to_sarif(rule_id, 0)["help"]["text"]
        assert ("Limitations:" in text) == bool(rule.limitations.strip()), rule_id


def test_a_scan_report_carries_both(tmp_path: Path) -> None:
    result = ScanResult(findings=[make_finding("AAK-PQC-KEX-001", "nginx.conf", "ssl_ecdh_curve X25519", 3)])
    run = json.loads(format_results(result, project_root=tmp_path))["runs"][0]
    (descriptor,) = run["tool"]["driver"]["rules"]
    assert descriptor["properties"]["precision"] == "high"
    assert "Limitations:" in descriptor["help"]["text"]
