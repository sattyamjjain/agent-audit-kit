"""Edits that weaken the gate itself, denied whatever they add.

An agent that may not add a finding could first switch the check off. So an edit
is denied, with no rule id, when it:

- removes or changes a hook handler whose command runs `agent-audit-kit==`,
  `agent-audit-kit hook` or `aak hook`, in a hook or settings file (a handler is
  compared with its event, its matcher group's own fields and every field of its
  own, so moving it to another event, narrowing its matcher, or dropping
  `onFailure` or `failClosed` all count); deleting or breaking the file counts too;
- turns on Claude Code's `disableAllHooks`, or turns off an `enabledPlugins` entry
  named for agent-audit-kit;
- adds or changes a key named `AAK_GUARD_*` anywhere in such a file (a settings
  `env`, Codex's `shell_environment_policy`);
- in `.agent-audit-kit.yml`: adds `exclude-rules` or `ignore-paths` entries,
  narrows `rules`, adds a waiver, adds or changes `baseline`, turns
  `inline-suppressions` back on after the file turned it off, adds, changes or
  removes `extends` (the org policy it runs under), or changes `severity-overrides`
  so a rule reports lower than before;
- adds an entry to the baseline file `.agent-audit-kit.yml` names.

Each of the last two silences findings as surely as removing the hook would. The
user can make any of these edits; the agent is told to ask.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

__all__ = ["AAK_COMMAND_RE", "WEAKENS", "aak_handlers", "weakening"]

WEAKENS = "this edit weakens the agent-audit-kit gate; ask the user to make it"

#: A command that runs the gate (or any pinned agent-audit-kit launch in a hook).
AAK_COMMAND_RE = re.compile(r"agent-audit-kit==|\bagent-audit-kit\s+hook\b|\baak\s+hook\b")

#: The fields a handler's client runs as a command line, in every hook dialect.
_COMMAND_FIELDS = ("command", "bash", "powershell", "commandWindows", "command_windows", "exec")

#: The file kinds whose hook handlers and `AAK_GUARD_*` keys are protected.
HANDLER_KINDS = frozenset({"hooks", "agent-settings", "codex-config"})
_CONFIG_NAMES = frozenset({".agent-audit-kit.yml", ".agent-audit-kit.yaml"})
_MAX_DEPTH = 64


def _runs_aak(node: dict[str, Any]) -> bool:
    return any(isinstance(node.get(k), str) and AAK_COMMAND_RE.search(node[k]) for k in _COMMAND_FIELDS)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def aak_handlers(doc: Any) -> Counter[str]:
    """Every handler in `doc` that runs agent-audit-kit, each keyed on where it sits:
    the object keys above it, the scalar fields of each list entry it sits in (a
    Claude Code matcher group, a Kiro hook entry), and the handler itself."""
    out: Counter[str] = Counter()
    stack: list[tuple[Any, tuple[str, ...], tuple[Any, ...], bool, int]] = [(doc, (), (), False, 0)]
    while stack:
        node, keys, scalars, in_list, depth = stack.pop()
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, dict):
            if _runs_aak(node):
                out[_canonical([list(keys), list(scalars), node])] += 1
                continue
            own = {k: v for k, v in node.items() if not isinstance(v, (dict, list))} if in_list else None
            inner = scalars + (own,) if own is not None else scalars
            for key, value in node.items():
                if isinstance(value, (dict, list)):
                    stack.append((value, keys + (str(key),), inner, False, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, keys, scalars, True, depth + 1))
    return out


def _guard_keys(doc: Any) -> Counter[str]:
    """Every `AAK_GUARD_*` key in `doc`, with where it sits and its value."""
    out: Counter[str] = Counter()
    stack: list[tuple[Any, tuple[str, ...], int]] = [(doc, (), 0)]
    while stack:
        node, keys, depth = stack.pop()
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and key.upper().startswith("AAK_GUARD_"):
                    out[_canonical([list(keys), key, value])] += 1
                if isinstance(value, (dict, list)):
                    stack.append((value, keys + (str(key),), depth + 1))
        elif isinstance(node, list):
            stack.extend((item, keys, depth + 1) for item in node)
    return out


def _enabled_aak_plugins(doc: Any) -> set[str]:
    plugins = doc.get("enabledPlugins") if isinstance(doc, dict) else None
    if not isinstance(plugins, dict):
        return set()
    return {k for k, v in plugins.items() if isinstance(k, str) and "agent-audit-kit" in k and v is True}


def _parse(path: Path, kind: str, data: bytes | None) -> Any:
    """The parsed document, or None when there is none or it does not parse (a
    broken file loads no hooks, so its handlers count as gone)."""
    if data is None:
        return None
    from agent_audit_kit.scanners._helpers import loads_jsonc, loads_toml

    text = data.decode("utf-8", "replace")
    try:
        if kind == "codex-config" or path.suffix.lower() == ".toml":
            return loads_toml(text, str(path))
        return loads_jsonc(text, str(path))
    except (ValueError, RecursionError):
        return None


def _handler_weakening(path: Path, kind: str, current: bytes | None, proposed: bytes | None) -> str | None:
    old, new = _parse(path, kind, current), _parse(path, kind, proposed)
    if aak_handlers(old) - aak_handlers(new):
        return f"it removes or changes an agent-audit-kit hook handler in {path.name}"
    if isinstance(new, dict) and new.get("disableAllHooks") is True and not (
        isinstance(old, dict) and old.get("disableAllHooks") is True
    ):
        return f"it turns on disableAllHooks in {path.name}"
    if _enabled_aak_plugins(old) - _enabled_aak_plugins(new):
        return f"it turns off the agent-audit-kit plugin in {path.name}"
    if _guard_keys(new) - _guard_keys(old):
        return f"it sets an AAK_GUARD_* variable in {path.name}"
    return None


def _yaml(path: Path, data: bytes | None, *, strict: bool) -> dict[str, Any]:
    """The config as a map; {} for no file. A file that is not YAML is {} as it
    is now, and a `ValueError` as the edit would leave it (`strict`)."""
    if data is None:
        return {}
    import yaml

    from agent_audit_kit.scanners._helpers import load_yaml

    try:
        doc = load_yaml(data.decode("utf-8", "replace"), str(path))
    except (yaml.YAMLError, RecursionError) as exc:
        if strict:
            raise ValueError(f"{path.name} as the edit leaves it is not YAML ({type(exc).__name__})") from None
        return {}
    return doc if isinstance(doc, dict) else {}


def _waivers(config: dict[str, Any]) -> Counter[str]:
    value = config.get("waivers")
    return Counter(_canonical(w) for w in value) if isinstance(value, list) else Counter()


def _set(config: dict[str, Any], key: str) -> set[str]:
    from agent_audit_kit.commands._common import _to_list

    return set(_to_list(config.get(key)) or ())


def _config_weakening(path: Path, current: bytes | None, proposed: bytes | None) -> str | None:
    """What an edit to `.agent-audit-kit.yml` loosens, or None.

    Raises:
        ValueError: the proposed file is not YAML the config reader reads.
    """
    old, new = _yaml(path, current, strict=False), _yaml(path, proposed, strict=True)
    for key in ("exclude-rules", "ignore-paths"):
        if _set(new, key) - _set(old, key):
            return f"it adds {key} to {path.name}"
    old_rules, new_rules = _set(old, "rules"), _set(new, "rules")
    if new_rules and (not old_rules or old_rules - new_rules):
        return f"it narrows rules in {path.name}"
    if _waivers(new) - _waivers(old):
        return f"it adds a waiver to {path.name}"
    if "baseline" in new and new.get("baseline") != old.get("baseline"):
        return f"it sets baseline in {path.name}"
    if old.get("inline-suppressions") is False and new.get("inline-suppressions", True) is not False:
        return f"it turns inline-suppressions back on in {path.name}"
    if old.get("extends") != new.get("extends"):
        return f"it changes extends, the org policy, in {path.name}"
    lowered = _lowered(old.get("severity-overrides"), new.get("severity-overrides"))
    if lowered:
        return f"it lowers {lowered} with severity-overrides in {path.name}"
    return None


def _lowered(old: object, new: object) -> str:
    """The first rule `severity-overrides` reports lower after the edit than before
    (an entry added, changed or removed), or ""; a malformed new value counts."""
    from agent_audit_kit.policy.overrides import SEVERITY_BY_NAME, lookup
    from agent_audit_kit.rules.builtin import RULES

    before = old if isinstance(old, dict) else {}
    after = new if isinstance(new, dict) else ({} if new is None else None)
    if after is None or any(not isinstance(k, str) or v not in SEVERITY_BY_NAME for k, v in after.items()):
        return "a rule" if after != before else ""
    named = {str(k) for k in (*before, *after)}
    ids = sorted({r for key in named for r in RULES if r == key or (key.endswith("*") and r.startswith(key[:-1]))})
    for rule_id in ids:
        was, now = lookup(before, rule_id), lookup(after, rule_id)
        level_before = SEVERITY_BY_NAME[was] if was in SEVERITY_BY_NAME else RULES[rule_id].severity
        level_after = SEVERITY_BY_NAME[now] if now in SEVERITY_BY_NAME else RULES[rule_id].severity
        if level_after < level_before:
            return rule_id
    return ""


def _baseline_entries(data: bytes | None) -> Counter[tuple[str, str, str]]:
    if not data:
        return Counter()
    from agent_audit_kit.scanners._helpers import loads_json
    from agent_audit_kit.suppression.baseline import _baseline_counts, _sarif_counts

    try:
        doc = loads_json(data, "<baseline>")
        if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
            return Counter(_sarif_counts(doc, "baseline"))
        if isinstance(doc, dict):
            return Counter(_baseline_counts(doc, "baseline"))
    except (ValueError, RecursionError):
        pass
    return Counter()


def baseline_path(root: Path) -> Path | None:
    """The baseline file the project's `.agent-audit-kit.yml` names, or None."""
    from agent_audit_kit.commands._common import _load_config

    value = _load_config(None, root).get("baseline")
    return Path(root, value).resolve() if isinstance(value, str) and value else None


def weakening(
    path: Path, kind: str, current: bytes | None, proposed: bytes | None, *, baseline: bool = False,
) -> str | None:
    """Why an edit from `current` to `proposed` (None: no file) weakens the gate,
    or None when it does not.

    Raises:
        ValueError: a proposed `.agent-audit-kit.yml` the config reader cannot read.
    """
    if baseline:
        if _baseline_entries(proposed) - _baseline_entries(current):
            return f"it adds an accepted finding to the baseline {path.name}"
        return None
    if path.name in _CONFIG_NAMES:
        return _config_weakening(path, current, proposed)
    if kind in HANDLER_KINDS:
        return _handler_weakening(path, kind, current, proposed)
    return None
