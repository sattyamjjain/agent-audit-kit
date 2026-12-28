"""The settings a scan runs with under an org policy, and where each came from.

The order, lowest first: the built-in defaults (`_config_keys.CONFIG_KEYS`), the
policy's `defaults`, the repository's `.agent-audit-kit.yml`, the command line,
then the floor. `layered_config` puts the policy's defaults under the
repository's config before `_common._apply_config_defaults` merges the command
line in as it always has; `setting_sources` says which of the four each value
came from; `clamp_settings`, `clamp_rules` and `clamp_waivers` then raise what
the floor bounds. Each change is a `Clamp`, printed on stderr as one line:

    policy acme-platform (sha256 1a2b3c4d): --fail-on none raised to high

A clamp raises; it never lowers. A value already as strict as the floor, or
stricter, is left alone, and a floor value that would loosen (`include-advisory:
false`, `allow-scanner-failure: true`) bounds nothing.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, replace
from datetime import date, timedelta
from fnmatch import fnmatchcase
from typing import Any

from agent_audit_kit.policy.model import FAIL_ON_STRICTNESS, OrgPolicy, rule_pattern_matches

__all__ = [
    "Clamp",
    "ORG_POLICY_RULE_PREFIX",
    "SOURCES",
    "clamp_rules",
    "clamp_settings",
    "clamp_waivers",
    "layered_config",
    "locked_rule_ids",
    "operator_settings",
    "setting_sources",
]

#: Where a setting's value came from, as `aak policy show` prints it.
SOURCES: tuple[str, ...] = ("default", "org-default", "repo", "cli", "floor")
#: The rules of the allow and deny lists: locked whenever a policy is in force.
ORG_POLICY_RULE_PREFIX = "AAK-ORGPOLICY-"

#: The flag of each `scan` parameter the floor bounds.
_FLAGS: dict[str, str] = {
    "fail_on": "--fail-on", "min_severity": "--severity", "max_feed_age": "--max-feed-age",
    "fail_on_stale_feed": "--fail-on-stale-feed", "include_advisory": "--include-advisory",
}
#: The reporting floor from the most findings shown to the fewest.
_SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Clamp:
    """One setting the floor changed.

    Attributes:
        key: The setting (`fail-on`, `exclude-rules`, `waivers[2]`).
        requested: The value asked for.
        enforced: The value in force, or why the request was dropped.
        source: Who asked: a flag (`--fail-on`), the config file's name, or
            `the policy's defaults`.
    """

    key: str
    requested: str
    enforced: str
    source: str

    def line(self, policy: OrgPolicy) -> str:
        if self.source.startswith("--"):
            asked = f"{self.source} {self.requested}"
        else:
            asked = f"{self.key} {self.requested} in {self.source}"
        return f"{policy.label}: {asked} {self.enforced}"


def layered_config(repo_config: Mapping[str, Any], policy: OrgPolicy | None) -> dict[str, Any]:
    """The policy's `defaults` with the repository's config over them."""
    if policy is None:
        return dict(repo_config)
    return {**policy.defaults, **repo_config}


def operator_settings(policy: OrgPolicy | None) -> dict[str, Any]:
    """The command-line switches (`verify-secrets`, `llm-scan`) the policy's
    `defaults` turn on, when the operator named the policy (`--org-policy`,
    `AAK_ORG_POLICY`). Each sends something out, so a policy the scanned
    repository's own `extends` names sets none."""
    from agent_audit_kit.commands._config_keys import policy_keys

    if policy is None or not policy.from_operator:
        return {}
    return {name: policy.defaults[name] for name in policy_keys() if name in policy.defaults}


def setting_sources(repo_config: Mapping[str, Any], merged_from: Mapping[str, str]) -> dict[str, str]:
    """`scan` parameter -> `default`, `org-default`, `repo` or `cli`, from the
    `cli` / `file` / `default` that `_apply_config_defaults(sources=...)` recorded:
    a value from the file is the repository's when its own config sets the key,
    else the policy's `defaults`."""
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    sources: dict[str, str] = {}
    for key in CONFIG_KEYS:
        source = merged_from.get(key.param or "")
        if source is None:
            continue
        if source == "file":
            source = "repo" if key.repo_settable and repo_config.get(key.name) is not None else "org-default"
        sources[str(key.param)] = source
    return sources


def _asker(param: str, flag: str, sources: Mapping[str, str], config_name: str) -> str | None:
    """Who set `param`, as a clamp line names it; None for the built-in default."""
    source = sources.get(param, "default")
    return {"cli": flag, "repo": config_name, "org-default": "the policy's defaults"}.get(source)


def clamp_settings(
    merged: dict[str, Any],
    sources: dict[str, str],
    policy: OrgPolicy,
    *,
    allow_scanner_failure: bool,
    config_name: str = ".agent-audit-kit.yml",
) -> tuple[bool, list[Clamp]]:
    """Raise `merged`'s gate, reporting floor and feed settings to the floor, in place.

    Returns:
        `--allow-scanner-failure` as the floor leaves it, and the clamps. A value
        the built-in default set is raised without a clamp line.
    """
    floor = policy.floor
    clamps: list[Clamp] = []
    askers = {param: _asker(param, flag, sources, config_name) for param, flag in _FLAGS.items()}

    def note(param: str, key: str, requested: object, enforced: str) -> None:
        sources[param] = "floor"
        asker = askers.get(param)
        if asker is not None:
            clamps.append(Clamp(key, str(requested), enforced, asker))
    if floor.fail_on is not None:
        current = str(merged["fail_on"])
        if FAIL_ON_STRICTNESS.index(current) < FAIL_ON_STRICTNESS.index(floor.fail_on):
            merged["fail_on"] = floor.fail_on
            merged["fail_on_default"] = False
            note("fail_on", "fail-on", current, f"raised to {floor.fail_on}")
    if floor.severity is not None:
        current = str(merged["min_severity"])
        if _SEVERITY_ORDER.index(current) > _SEVERITY_ORDER.index(floor.severity):
            merged["min_severity"] = floor.severity
            note("min_severity", "severity", current, f"lowered to {floor.severity} (the floor lists more)")
    if floor.max_feed_age is not None:
        current_age = int(merged["max_feed_age"])
        if current_age == 0 or current_age > floor.max_feed_age:
            merged["max_feed_age"] = floor.max_feed_age
            note("max_feed_age", "max-feed-age", current_age, f"capped at {floor.max_feed_age}")
    for param, key, on in (
        ("fail_on_stale_feed", "fail-on-stale-feed", floor.fail_on_stale_feed),
        ("include_advisory", "include-advisory", floor.include_advisory),
    ):
        if on and not merged[param]:
            merged[param] = True
            note(param, key, "false", "turned on")
    allowed = allow_scanner_failure
    if floor.allow_scanner_failure is False and allow_scanner_failure:
        allowed = False
        clamps.append(Clamp("allow-scanner-failure", "true", "refused: the policy forbids it",
                            "--allow-scanner-failure"))
    return allowed, clamps


def locked_rule_ids(policy: OrgPolicy, known: Collection[str]) -> frozenset[str]:
    """The rule ids a repository cannot turn off or suppress: the floor's
    `locked-rules`, and every AAK-ORGPOLICY rule when the policy has a list for
    them to judge (without one they report nothing, so locking them would only
    add clamp lines)."""
    patterns = policy.floor.locked_rules
    lists = policy.has_lists
    return frozenset(
        rule_id for rule_id in known
        if (lists and rule_id.startswith(ORG_POLICY_RULE_PREFIX))
        or any(rule_pattern_matches(p, rule_id) for p in patterns)
    )


def clamp_rules(
    rules: list[str] | None,
    exclude_rules: list[str] | None,
    ignore_paths: list[str] | None,
    policy: OrgPolicy,
    locked: frozenset[str],
    sources: Mapping[str, str],
    *,
    config_name: str = ".agent-audit-kit.yml",
) -> tuple[list[str] | None, list[str] | None, list[str] | None, list[Clamp]]:
    """`--rules` (and a preset), `--exclude-rules` and `ignore-paths` as the floor leaves them.

    A rule list that leaves a locked rule out gets it back; an exclusion of a
    locked rule is dropped; an ignored path outside `allowed-ignore-paths` is
    scanned again.
    """
    clamps: list[Clamp] = []
    if rules:
        missing = sorted(locked - set(rules))
        if missing:
            rules = list(rules) + missing
            asker = _asker("rules", "--rules", sources, config_name) or "--rules"
            clamps.append(Clamp("rules", "leaves out " + ", ".join(missing), "run anyway: locked", asker))
    if exclude_rules:
        dropped = [r for r in exclude_rules if r in locked]
        if dropped:
            exclude_rules = [r for r in exclude_rules if r not in locked]
            asker = _asker("exclude_rules", "--exclude-rules", sources, config_name) or "--exclude-rules"
            clamps.append(Clamp("exclude-rules", ", ".join(dropped), "not excluded: locked", asker))
    allowed = policy.floor.allowed_ignore_paths
    if ignore_paths and allowed is not None:
        restored = [p for p in ignore_paths if not _ignore_allowed(p, allowed)]
        if restored:
            ignore_paths = [p for p in ignore_paths if _ignore_allowed(p, allowed)]
            asker = _asker("ignore_paths", "--ignore-paths", sources, config_name) or "--ignore-paths"
            clamps.append(Clamp("ignore-paths", ", ".join(restored), "scanned anyway: outside allowed-ignore-paths",
                                asker))
    return rules, exclude_rules, ignore_paths, clamps


def _ignore_allowed(entry: str, allowed: tuple[str, ...]) -> bool:
    """Whether an ignored path lies under one of `allowed-ignore-paths`' globs
    (`vendor/**` allows `vendor` and everything below it)."""
    path = entry.replace("\\", "/").strip().strip("/")
    while path.startswith("./"):
        path = path[2:]
    for pattern in allowed:
        glob = pattern.replace("\\", "/").strip().strip("/")
        base = glob[:-3] if glob.endswith("/**") else glob
        if path == base or path.startswith(base + "/") or fnmatchcase(path, glob):
            return True
    return False


def clamp_waivers(
    waivers: tuple[Any, ...], policy: OrgPolicy, locked: frozenset[str], today: date,
) -> tuple[tuple[Any, ...], list[Clamp]]:
    """The config's waivers as the floor leaves them: one on a locked rule or a
    rule `forbid-rules` names is dropped (its findings stay open), and an
    `expires` past `max-days` from today is brought in to that day."""
    floor = policy.floor.waivers
    kept: list[Any] = []
    clamps: list[Clamp] = []
    for waiver in waivers:
        key = f"waivers[{waiver.index}]"
        if waiver.rule in locked or any(rule_pattern_matches(p, waiver.rule) for p in floor.forbid_rules):
            why = "locked" if waiver.rule in locked else "named in forbid-rules"
            clamps.append(Clamp(key, waiver.rule, f"dropped: the rule is {why}", waiver.source))
            continue
        if floor.max_days is not None and waiver.expires > today + timedelta(days=floor.max_days):
            limit = today + timedelta(days=floor.max_days)
            clamps.append(Clamp(key, f"{waiver.rule} to {waiver.expires.isoformat()}",
                                f"ends on {limit.isoformat()} (max-days {floor.max_days})", waiver.source))
            waiver = replace(waiver, expires=limit)
        kept.append(waiver)
    return tuple(kept), clamps
