"""The advisory tier: rules whose findings `aak scan` leaves out of its report unless asked.

A rule joins when it fires on at least `ADVISORY_MIN_HIT_RATE` percent of the
public MCP configs the State of MCP report scanned
(`research/state-of-mcp-2026/results.json`, `rule_hit_rate`). At that rate it
describes the ecosystem's posture rather than a defect in the project being
scanned, and listed on every run it buries the findings that are one. The tier
is posture advice, never a defect class, so it holds no rule above MEDIUM and
the default gate (CRITICAL) and `--ci` (HIGH) never see a difference.
`tests/test_rule_tiers.py` holds both bounds.

Hiding changes nothing about the rule: its severity, its registry entry and what
`engine.run_scan` returns stay as they are, so the engine's stand-downs, the State
of MCP harness, `aak score`, `aak check-file` and the hooks see the same findings
as before. `aak scan` and the MCP server's `aak_scan_project` (which is `aak scan`
with the project's config) call `hide_advisory` after the suppressions and before
scoring and the gate, so a hidden finding neither lowers the score nor fails a
build, and each report says how many it hid (`ScanResult.advisory_hidden`).
`--include-advisory`, the config key `include-advisory`, or naming the rule in
`--rules` shows them, unchanged.
"""

from __future__ import annotations

from collections.abc import Iterable

from agent_audit_kit.models import ScanResult

__all__ = ["ADVISORY", "ADVISORY_MIN_HIT_RATE", "hide_advisory"]

#: The rules in the tier. AAK-MCP-ATTEST-001 asks every MCP server entry for an
#: attestation key that almost no client config carries.
ADVISORY: frozenset[str] = frozenset({"AAK-MCP-ATTEST-001"})

#: The published criterion: the percent of State of MCP configs a rule must fire on
#: before it may join the tier.
ADVISORY_MIN_HIT_RATE = 80.0


def hide_advisory(result: ScanResult, *, include: bool = False, rules: Iterable[str] | None = None) -> int:
    """Drop the advisory-tier findings from `result.findings` and count them.

    Args:
        result: The scan result, after its suppressions.
        include: `--include-advisory`: keep every finding.
        rules: The `--rules` list; an advisory rule named there is kept, since
            naming it is asking for it.

    Returns:
        How many findings were dropped, also set as `result.advisory_hidden`.
        With nothing to drop, `result.findings` is left as it was.
    """
    asked = ADVISORY.intersection(rules or ())
    hidden = 0 if include else sum(1 for f in result.findings if f.rule_id in ADVISORY and f.rule_id not in asked)
    if hidden:
        result.findings = [f for f in result.findings if f.rule_id not in ADVISORY or f.rule_id in asked]
    result.advisory_hidden = hidden
    return hidden
