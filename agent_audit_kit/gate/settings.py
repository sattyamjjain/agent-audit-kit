"""What the gate denies on and what it does when it cannot decide.

Three sources, read in this order:

1. the options on the hook command (`--fail-on`, `--on-failure allow|block`,
   `--shell block|warn|off`), which whoever installed the hook wrote;
2. the environment: `AAK_GUARD_SKIP_ON_ERROR=1` (`--on-failure allow`),
   `AAK_GUARD_SKIP_SHELL=1` (`--shell off`), `AAK_GUARD_DISABLE=1` (no decision
   on anything); an environment value overrides the option;
3. the project's `.agent-audit-kit.yml` `gate:` keys `fail-on`, `on-failure` and
   `shell`, which can only tighten what 1 and 2 give. The repository is not
   trusted to lower its own gate, so a looser value there is ignored with a note
   on stderr.

The variable names are ones AAK-TRUST-010 reports when a project settings `env`
sets them (measured: each has an off word, DISABLE or SKIP, and a guard word),
so a repository that commits one to switch the gate off for every contributor
is reported.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

__all__ = [
    "DEFAULT",
    "ENV_DISABLE",
    "ENV_SKIP_ON_ERROR",
    "ENV_SKIP_SHELL",
    "FAIL_ON_LEVELS",
    "GateSettings",
    "ON_FAILURE",
    "SHELL_MODES",
    "from_options",
    "with_project",
]

ENV_SKIP_ON_ERROR = "AAK_GUARD_SKIP_ON_ERROR"
ENV_SKIP_SHELL = "AAK_GUARD_SKIP_SHELL"
ENV_DISABLE = "AAK_GUARD_DISABLE"

#: The `--fail-on` levels, loosest first. There is no `none`: `AAK_GUARD_DISABLE=1`
#: turns the gate off.
FAIL_ON_LEVELS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
#: `--on-failure` values, loosest first.
ON_FAILURE: tuple[str, ...] = ("allow", "block")
#: `--shell` values, loosest first.
SHELL_MODES: tuple[str, ...] = ("off", "warn", "block")

_ORDER = {"fail-on": FAIL_ON_LEVELS, "on-failure": ON_FAILURE, "shell": SHELL_MODES}
_FIELD = {"fail-on": "fail_on", "on-failure": "on_failure", "shell": "shell"}


@dataclass(frozen=True)
class GateSettings:
    """The gate's settings for one hook run.

    Attributes:
        fail_on: Deny an edit that adds a finding at or above this level.
        on_failure: `block` denies an edit to a gated file when the gate cannot
            check it; `allow` lets it through with a note.
        shell: `block` denies a launch or install command the feeds list, `warn`
            only notes it, `off` does not look.
        disabled: `AAK_GUARD_DISABLE` is set: no decision on anything.
        notes: What was ignored and why, for stderr.
    """

    fail_on: str = "high"
    on_failure: str = "block"
    shell: str = "block"
    disabled: bool = False
    notes: tuple[str, ...] = field(default=())


DEFAULT = GateSettings()


def _on(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def from_options(
    fail_on: str | None = None,
    on_failure: str | None = None,
    shell: str | None = None,
    env: Mapping[str, str] | None = None,
) -> GateSettings:
    """The settings from the hook command's options and the environment (sources 1 and 2)."""
    env = os.environ if env is None else env
    settings = GateSettings(
        fail_on=fail_on or DEFAULT.fail_on,
        on_failure=on_failure or DEFAULT.on_failure,
        shell=shell or DEFAULT.shell,
    )
    if _on(env, ENV_SKIP_ON_ERROR):
        settings = replace(settings, on_failure="allow")
    if _on(env, ENV_SKIP_SHELL):
        settings = replace(settings, shell="off")
    if _on(env, ENV_DISABLE):
        settings = replace(settings, disabled=True)
    return settings


def _tighter(key: str, current: str, wanted: str) -> bool:
    """Every order is loosest first (a lower `fail-on` level denies more)."""
    order = _ORDER[key]
    return order.index(wanted) > order.index(current)


def _with(settings: GateSettings, key: str, value: str) -> GateSettings:
    if key == "fail-on":
        return replace(settings, fail_on=value)
    if key == "on-failure":
        return replace(settings, on_failure=value)
    return replace(settings, shell=value)


def with_project(settings: GateSettings, config: Mapping[str, Any]) -> GateSettings:
    """`settings` tightened by the project config's `gate:` keys (source 3).

    A key that would loosen, an unknown key and a value outside its choices are
    ignored, each with a note.
    """
    gate = config.get("gate")
    if gate is None:
        return settings
    notes = list(settings.notes)
    if not isinstance(gate, Mapping):
        notes.append("gate: in .agent-audit-kit.yml is not a map; ignored")
        return replace(settings, notes=tuple(notes))
    for key, value in gate.items():
        if key not in _ORDER:
            notes.append(f"gate: {key} in .agent-audit-kit.yml is not a gate key; ignored")
            continue
        if value is False and key == "shell":
            value = "off"  # YAML 1.1 reads a bare `off` as false
        if not isinstance(value, str) or value.lower() not in _ORDER[key]:
            notes.append(f"gate: {key} must be one of {', '.join(_ORDER[key])}; ignored")
            continue
        text = value.lower()
        current = getattr(settings, _FIELD[key])
        if text == current:
            continue
        if _tighter(key, current, text):
            settings = _with(settings, key, text)
        else:
            notes.append(
                f"gate: {key}: {text} in .agent-audit-kit.yml would loosen the gate ({current}); "
                "a repository cannot lower its own gate, so it is ignored"
            )
    return replace(settings, notes=tuple(notes))
