"""The `precision` a SARIF rule descriptor claims, only where a benchmark measured the rule.

GitHub orders code-scanning results by level and by the rule's `precision`
(`very-high`, `high`, `medium` or `low`; optional), which says how often the rule's
results are true. Every descriptor used to say `high`, rules held out of the gate
included, though most rules have never been measured. A level is now written only
from a rule's own published count:

- the count comes from a benchmark's per-rule results, copied into `MEASURED` with
  the file it comes from;
- it needs `MIN_ADJUDICATED` (10) adjudicated findings or more, the per-rule
  minimum of the real-configs study (`benchmarks/neutral/real_configs/RESULTS.md`);
  below that a rate says how rarely the rule fires, not how precise it is;
- the level follows `BAR`, the 80% point precision every precision page in the repo
  uses to let a rule gate: `high` at or above it, `low` below it;
- a rule held out of the gate (`rules/gating.py`) never claims `high`: it leaves
  the hold in the change that publishes its number, and claims the level then.

Every other rule, most of them, claims nothing, and the descriptor has no
`precision` key. `tests/test_sarif_precision.py` checks each row against the file it
names, and fails when one of those files measures a rule on enough findings that
has no row here, so a re-run that moves a count fails the suite until this table
follows.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent_audit_kit.rules import gating

__all__ = ["BAR", "MEASURED", "MIN_ADJUDICATED", "Measured", "sarif_precision"]

MIN_ADJUDICATED = 10
BAR = 0.80

_REAL_CONFIGS = "benchmarks/neutral/real_configs/results.json"
_SETTINGS = "benchmarks/settings_helpers/verdicts.json"
_PQ = "benchmarks/pq_readiness/results.json"


@dataclass(frozen=True)
class Measured:
    """A rule's published count: true positives over every adjudicated finding
    (an ambiguous verdict counts against), and the file the count comes from."""

    true_positives: int
    adjudicated: int
    source: str


MEASURED: dict[str, Measured] = {
    # AI-rated verdicts on HIGH and CRITICAL findings in public MCP client configs.
    "AAK-MCP-003": Measured(13, 31, _REAL_CONFIGS),
    # AI-rated verdicts on VS Code settings from public repositories.
    "AAK-PERM-AUTOAPPROVE-001": Measured(13, 14, _SETTINGS),
    # Verdicts on files from public MCP and agent repositories, after the 7e36ca41 fixes.
    "AAK-PQC-JOSE-001": Measured(35, 35, _PQ),
    "AAK-PQC-KEX-001": Measured(30, 30, _PQ),
    "AAK-PQC-KEX-002": Measured(48, 48, _PQ),
    "AAK-PQC-KEX-003": Measured(23, 23, _PQ),
}


def sarif_precision(rule_id: str) -> str | None:
    """`high` or `low` from the rule's published count, or None where nothing was measured."""
    row = MEASURED.get(rule_id)
    if row is None or row.adjudicated < MIN_ADJUDICATED:
        return None
    if row.true_positives < BAR * row.adjudicated:
        return "low"
    return None if rule_id in gating.NOT_GATING else "high"
