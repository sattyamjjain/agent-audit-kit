"""Which rules a scan could judge, so a report does not call an unread control met.

A framework report used to mark a control PASS whenever no finding landed on it,
so an empty folder met every control of every framework. A rule judged something
only when it was in the run's rule set and a scanner that owns it read at least one
file outside the ignored paths. `ScanResult.rules_run` and `ScanResult.modules_read`
record the two halves, and `rule_owners` joins a scanner to the rules it names.

The answer leans towards "not assessed": a rule no scanner module names in its own
code (a few come from a shared helper), and one whose scanner lists a file only when
it reports something, count as not judged unless they reported.
"""

from __future__ import annotations

from collections.abc import Collection

from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.frameworks import FRAMEWORKS, group_findings, rules_for_control

__all__ = ["judged_rules", "not_assessed"]


def judged_rules(result: ScanResult) -> frozenset[str] | None:
    """The rules that had a file to read in this scan.

    None when it cannot be told: a `ScanResult` built by hand that says files were
    scanned but not by what, or an install without its Python sources, which
    `rule_owners` reads. A report then treats every control as judged.
    """
    if result.modules_read is None:
        return None if result.files_scanned else frozenset()
    from agent_audit_kit.rule_owners import rules_named_by

    named = rules_named_by(result.modules_read)
    if result.modules_read and not named:
        return None
    return frozenset(named if result.rules_run is None else named & result.rules_run)


def not_assessed(result: ScanResult, framework_key: str, judged: Collection[str] | None) -> tuple[str, ...]:
    """The framework's controls this scan could not judge, in table order: no rule
    mapped to one is in `judged`, and no finding, open or accepted, landed on it."""
    if judged is None or framework_key not in FRAMEWORKS:
        return ()
    found = group_findings([*result.findings, *result.suppressed], framework_key)
    return tuple(
        name for name, spec in FRAMEWORKS[framework_key].controls.items()
        if not found[name] and not any(rule in judged for rule in rules_for_control(spec))
    )
