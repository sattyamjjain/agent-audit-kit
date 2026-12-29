"""`aak scan --diff REF`: say so when the change edits the scan's own config and loosens it.

A pull request can edit `.agent-audit-kit.yml` beside the code it changes, so it can
turn off the rule that would have reported it. This compares the root config (or the
`--config` file, when it lies in the project), each nested config the scan used and the
baseline file with the versions the diff starts from, and returns one `config-loosened`
notice for each file that now asks for less. It gates nothing: an org policy's floor
is what holds a setting (docs/how-to/org-policy.md).

It is offline, and runs only with `--diff`, since nothing else names a version to
compare with. A setting the command line gives is not compared, because the config's
value was not used. The text of a notice reaches a pull-request comment, so a value from
the repository is shown only when it is plain (`_PLAIN`), and counted otherwise.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml

from agent_audit_kit.commands._common import _to_list
from agent_audit_kit.config_tree import CONFIG_NAME, ConfigTree
from agent_audit_kit.diff import NotShown, base_texts
from agent_audit_kit.malicious_feed import DEFAULT_MAX_FEED_AGE_DAYS
from agent_audit_kit.models import Notice
from agent_audit_kit.policy.model import FAIL_ON_STRICTNESS, rule_pattern_matches

__all__ = ["KIND", "loosened", "notices"]

KIND = "config-loosened"
#: Configs compared in one run; a change that edits more gets a line saying so.
MAX_FILES = 20
_SHOWN = 5
_PLAIN = re.compile(r"[A-Za-z0-9_./*-]{1,80}")
_SEVERITIES = ("info", "low", "medium", "high", "critical")
_ACCEPTS = "accepts_"


def notices(
    project_root: Path,
    ref: str,
    changed: Collection[str],
    *,
    config: Mapping[str, Any],
    config_path: str | None,
    tree: ConfigTree | None,
    from_cli: Collection[str] = (),
    baseline: Path | None = None,
    suppressions: bool = True,
) -> list[Notice]:
    """The `config-loosened` notices of one `--diff` run.

    Args:
        project_root: The scanned directory.
        ref: `--diff`'s ref.
        changed: The changed paths, relative to `project_root` (`diff._changed_paths`).
        config: The root config as the scan loaded it.
        config_path: `--config`'s value, if any.
        tree: The nested configs the scan used.
        from_cli: The settings the command line gave, by `CONFIG_KEYS` param name.
        baseline: The baseline file in force.
        suppressions: False under `--no-suppressions`, when no waiver, comment or
            baseline accepts anything.
    """
    root_file = _inside(project_root, Path(config_path)) if config_path else CONFIG_NAME
    nested = [f"{scope.directory}/{CONFIG_NAME}" for scope in tree.scopes] if tree is not None else []
    edited = [name for name in ([root_file] if root_file else []) + nested if name in changed]
    old = base_texts(project_root, ref, edited[:MAX_FILES])
    found: list[Notice] = []
    for name in edited[:MAX_FILES]:
        label = name if _PLAIN.fullmatch(name) else f"a nested {CONFIG_NAME}"
        before = _mapping(old[name])
        after = config if name == root_file else _read(project_root / name)
        if before is None or after is None:
            found.append(Notice(KIND, f"This change edits {label}, the scan's own config, and the version it "
                                      "started from could not be read, so whether it loosens the scan was not "
                                      "checked.", name))
            continue
        ways = loosened(before, after, nested=name != root_file, from_cli=from_cli, suppressions=suppressions)
        if ways:
            found.append(Notice(KIND, f"This change edits {label}, the scan's own config, and loosens the scan: "
                                      f"{'; '.join(ways)}. Review it before relying on this result.", name))
    if len(edited) > MAX_FILES:
        found.append(Notice(KIND, f"This change edits {len(edited)} of the scan's configs; the first {MAX_FILES} "
                                  "were compared with the versions they started from."))
    accepted = _inside(project_root, baseline) if baseline and suppressions else None
    if accepted is not None and accepted in changed:
        found.append(Notice(KIND, "This change edits the baseline, which lists the findings the scan accepts. "
                                  "Review it before relying on this result.", accepted))
    return found


def loosened(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    nested: bool = False,
    from_cli: Collection[str] = (),
    suppressions: bool = True,
) -> list[str]:
    """How `after` asks for less than `before`, one phrase for each setting.

    `nested` compares only the keys a config below the root sets for its directory.
    """
    ways: list[str | None] = []

    def both(name: str) -> tuple[Any, Any]:
        return before.get(name), after.get(name)

    if "exclude_rules" not in from_cli:
        ways.append(_more("exclude-rules", _added(*both("exclude-rules"))))
    if "ignore_paths" not in from_cli:
        ways.append(_more("ignore-paths", _added(*both("ignore-paths"))))
    ways.append(_lowered(*both("severity-overrides")))
    dropped = _added(after.get("custom-rules"), before.get("custom-rules"))
    ways.append(f"`custom-rules` drops {_show(dropped)}" if dropped else None)
    if "include_advisory" not in from_cli and _turned(True, *both("include-advisory")):
        ways.append("`include-advisory` is no longer on")
    if suppressions:
        ways.append(_waivers(*both("waivers")))
        if _turned(False, *both("inline-suppressions")):
            ways.append("`inline-suppressions` lets `aak-ignore` comments accept findings again")
    if not nested:
        ways += _root_only(before, after, from_cli, suppressions)
    return [way for way in ways if way]


def _root_only(
    before: Mapping[str, Any], after: Mapping[str, Any], from_cli: Collection[str], suppressions: bool,
) -> Iterable[str | None]:
    if "rules" not in from_cli:
        was, now = _items(before.get("rules")), _items(after.get("rules"))
        if now and not was:
            yield f"`rules` now runs only {len(now)} rule(s)"
        elif now and set(was) - set(now):
            yield f"`rules` drops {_show([rule for rule in was if rule not in now])}"
    if "fail_on" not in from_cli:
        yield _step("fail-on", before, after, "critical", FAIL_ON_STRICTNESS.index)
    if "min_severity" not in from_cli:
        yield _step("severity", before, after, "low", lambda name: -_SEVERITIES.index(name))
    if "fail_on_stale_feed" not in from_cli and _turned(True, before.get("fail-on-stale-feed"),
                                                        after.get("fail-on-stale-feed")):
        yield "`fail-on-stale-feed` is no longer on"
    if "max_feed_age" not in from_cli:
        was_age, now_age = _age(before), _age(after)
        if was_age != now_age and (now_age == 0 or 0 < was_age < now_age):
            yield f"`max-feed-age` goes from {was_age} to {now_age}"
    if suppressions and "baseline" not in from_cli and after.get("baseline") not in (None, before.get("baseline")):
        yield "`baseline` names another file of accepted findings"
    if before.get("extends") and after.get("extends") != before.get("extends"):
        yield "`extends` no longer names the same org policy"
    for key in sorted(k for k in after if isinstance(k, str) and k.startswith(_ACCEPTS)):
        if after[key] is True and before.get(key) is not True:
            yield f"`{key}` is on" if _PLAIN.fullmatch(key) else None


def _items(value: Any) -> list[str]:
    return _to_list(value) or [] if isinstance(value, (str, list)) else []


def _added(was: Any, now: Any) -> list[str]:
    known = set(_items(was))
    return [item for item in dict.fromkeys(_items(now)) if item not in known]


def _show(items: list[str]) -> str:
    plain = [item for item in items if _PLAIN.fullmatch(item)][:_SHOWN]
    rest = len(items) - len(plain)
    return ", ".join(plain) + (f"{' and ' if plain else ''}{rest} {'more' if plain else 'entries'}" if rest else "")


def _more(key: str, added: list[str]) -> str | None:
    return f"`{key}` adds {_show(added)}" if added else None


def _turned(value: bool, was: Any, now: Any) -> bool:
    """Whether a switch the old config set to `value` is no longer set to it."""
    return was is value and now is not value


def _step(
    key: str, before: Mapping[str, Any], after: Mapping[str, Any], default: str, strictness: Callable[[str], int],
) -> str | None:
    was, now = (str(side.get(key) or default).lower() for side in (before, after))
    try:
        looser = strictness(now) < strictness(was)
    except ValueError:  # not a level this version knows; the scan has its own error for that
        return None
    return f"`{key}` goes from {was} to {now}" if looser else None


def _age(config: Mapping[str, Any]) -> int:
    value = config.get("max-feed-age")
    return value if isinstance(value, int) and not isinstance(value, bool) else DEFAULT_MAX_FEED_AGE_DAYS


def _waivers(was: Any, now: Any) -> str | None:
    known = was if isinstance(was, list) else []
    added = [waiver for waiver in now if waiver not in known] if isinstance(now, list) else []
    return f"`waivers` adds or changes {len(added)}" if added else None


def _lowered(was: Any, now: Any) -> str | None:
    """The `severity-overrides` that now give a rule a lower severity than it had."""
    old = {str(k): str(v).lower() for k, v in was.items()} if isinstance(was, dict) else {}
    new = {str(k): str(v).lower() for k, v in now.items()} if isinstance(now, dict) else {}
    moved = [pattern for pattern in dict.fromkeys([*old, *new]) if old.get(pattern) != new.get(pattern)]
    if not moved:
        return None
    from agent_audit_kit.rules.builtin import RULES

    lower = []
    for pattern in moved:
        own = [_rank(rule.severity.value) for rule_id, rule in RULES.items() if rule_pattern_matches(pattern, rule_id)]
        before = _rank(old[pattern]) if pattern in old else max(own, default=-1)
        after = _rank(new[pattern]) if pattern in new else min(own, default=len(_SEVERITIES))
        if after < before:
            lower.append(pattern)
    return f"`severity-overrides` lowers {_show(lower)}" if lower else None


def _rank(severity: str) -> int:
    return _SEVERITIES.index(severity) if severity in _SEVERITIES else -1


def _inside(project_root: Path, target: Path) -> str | None:
    """`target` relative to the project, or None when it lies outside."""
    for path, root in ((target.absolute(), project_root.absolute()), (target.resolve(), project_root.resolve())):
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            continue
    return None


def _mapping(text: str | NotShown | None) -> dict[str, Any] | None:
    """The config in `text`, `{}` for a file that was not there, None when it cannot be read."""
    from agent_audit_kit.scanners._helpers import load_yaml

    if text is None:
        return {}
    if isinstance(text, NotShown):
        return None
    try:
        data = load_yaml(text, None)
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else {} if data is None else None


def _read(path: Path) -> dict[str, Any] | None:
    from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, read_text_capped

    try:
        return _mapping(read_text_capped(path, CONFIG_MAX_BYTES))
    except (OSError, UnicodeDecodeError):
        return None
