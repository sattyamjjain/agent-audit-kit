"""One lookup for a rule id: AAK's registry first, then the custom rules of the run.

The reports, the gate and the suppressions all describe a finding through its rule.
AAK's own rules are `rules.builtin.RULES`; a custom rule (`agent_audit_kit.custom_rules`)
is never added there, so every count and page about AAK's rules stays its own. While
a scan that loaded custom rules runs, `active(rules)` holds them in a context
variable, and `lookup` finds them after the registry. Outside that block a custom id
is unknown again, as it is to a later scan that did not load it.

A caller of `engine.run_scan` that formats the result itself wraps both in
`active(rules)`; `aak scan` does.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

from agent_audit_kit.rules.builtin import RULES, RuleDefinition

if TYPE_CHECKING:
    from agent_audit_kit.custom_rules.model import CustomRule

__all__ = ["active", "custom_rule", "current", "hold", "is_custom", "lookup", "scope"]

_ACTIVE: ContextVar[dict[str, CustomRule] | None] = ContextVar("aak_custom_rules", default=None)


@contextmanager
def active(rules: Iterable[CustomRule]) -> Iterator[None]:
    """Make `rules` known to `lookup` for the block, in place of any held before."""
    token = _ACTIVE.set({rule.rule_id: rule for rule in rules})
    try:
        yield
    finally:
        _ACTIVE.reset(token)


@contextmanager
def scope() -> Iterator[None]:
    """Restore, when the block ends, the custom rules held when it began: for a
    command that loads its rules partway through (`hold`)."""
    token = _ACTIVE.set(_ACTIVE.get())
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def hold(rules: Iterable[CustomRule]) -> None:
    """Make `rules` known to `lookup` until the enclosing `scope()` ends."""
    _ACTIVE.set({rule.rule_id: rule for rule in rules})


def current() -> tuple[CustomRule, ...]:
    """The custom rules the running scan loaded."""
    held = _ACTIVE.get()
    return tuple(held.values()) if held else ()


def custom_rule(rule_id: str) -> CustomRule | None:
    """The running scan's custom rule `rule_id`, or None."""
    held = _ACTIVE.get()
    return held.get(rule_id) if held else None


def is_custom(rule_id: str) -> bool:
    return custom_rule(rule_id) is not None


def lookup(rule_id: str) -> RuleDefinition | None:
    """The rule `rule_id`: AAK's own, else the running scan's custom rule, else None."""
    rule = RULES.get(rule_id)
    if rule is not None:
        return rule
    custom = custom_rule(rule_id)
    return custom.to_rule_definition() if custom is not None else None
