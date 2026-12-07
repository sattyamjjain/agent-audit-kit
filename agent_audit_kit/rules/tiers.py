"""The advisory tier: rules whose findings AAK's reports leave out unless asked.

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
of MCP harness, `aak fix`, `aak vet` and the config gate's decisions see the same
findings as before. Every path that reports findings applies the tier the same
way, after the suppressions and before a score or a gate, so no two of them
disagree: `aak scan`, `aak score` and its badge, `aak notify`, `aak report`, the
one-file checks (`aak check-file`, `aak scan --stdin`, the language server, the
MCP server's two scan tools) and the session-start summary. Each says how many it
hid where it has room (`ScanResult.advisory_hidden`). `--include-advisory`, the
config key `include-advisory`, or naming the rule in `--rules` (or the config's
`rules`) shows them, unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from agent_audit_kit.models import ScanResult

__all__ = [
    "ADVISORY", "ADVISORY_MIN_HIT_RATE", "config_hidden_rules", "hidden_rules", "hide_advisory", "hide_for_config",
]

#: The rules in the tier. AAK-MCP-ATTEST-001 asks every MCP server entry for an
#: attestation key that almost no client config carries.
ADVISORY: frozenset[str] = frozenset({"AAK-MCP-ATTEST-001"})

#: The published criterion: the percent of State of MCP configs a rule must fire on
#: before it may join the tier.
ADVISORY_MIN_HIT_RATE = 80.0


def hidden_rules(*, include: bool = False, rules: Iterable[str] | None = None) -> frozenset[str]:
    """The advisory rules a report hides: none with `include`, else those `rules` does not name.

    Args:
        include: `--include-advisory` or the config's `include-advisory`.
        rules: The `--rules` list (or the config's `rules`); naming a rule is
            asking for it.
    """
    return frozenset() if include else ADVISORY.difference(rules or ())


def hide_advisory(
    result: ScanResult, *, include: bool = False, rules: Iterable[str] | None = None,
    shown_at: Callable[[str], bool] | None = None,
) -> int:
    """Drop the advisory-tier findings from `result.findings` and count them.

    Args:
        result: The scan result, after its suppressions.
        include: `--include-advisory`: keep every finding.
        rules: The `--rules` list; an advisory rule named there is kept, since
            naming it is asking for it.
        shown_at: Whether the files at a path list them (a nested config's
            `include-advisory`, `config_tree`); a finding there is kept.

    Returns:
        How many findings were dropped, also set as `result.advisory_hidden`.
        With nothing to drop, `result.findings` is left as it was.
    """
    hidden_ids = hidden_rules(include=include, rules=rules)

    def hidden(rule_id: str, path: str) -> bool:
        return rule_id in hidden_ids and not (shown_at is not None and shown_at(path))

    count = sum(1 for f in result.findings if hidden(f.rule_id, f.file_path or ""))
    if count:
        result.findings = [f for f in result.findings if not hidden(f.rule_id, f.file_path or "")]
    result.advisory_hidden = count
    return count


def _rule_list(value: object) -> list[str]:
    """A config's `rules`: a YAML list or a comma-separated string, as `_common._to_list` reads it."""
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if v]
    return []


def config_hidden_rules(
    config: Mapping[str, Any], *, include: bool = False, rules: Iterable[str] | None = None,
) -> frozenset[str]:
    """`hidden_rules` for a command that read `.agent-audit-kit.yml` into `config`:
    the flag or the config's `include-advisory` shows them all, and `rules` (the
    command line's, else the config's) shows those it names."""
    named = list(rules) if rules else _rule_list(config.get("rules"))
    return hidden_rules(include=include or bool(config.get("include-advisory", False)), rules=named)


def hide_for_config(
    result: ScanResult, config: Mapping[str, Any], *, include: bool = False, rules: Iterable[str] | None = None,
    shown_at: Callable[[str], bool] | None = None,
) -> int:
    """`hide_advisory` with the settings `config_hidden_rules` reads."""
    hidden_ids = config_hidden_rules(config, include=include, rules=rules)
    return hide_advisory(result, rules=ADVISORY - hidden_ids, shown_at=shown_at)
