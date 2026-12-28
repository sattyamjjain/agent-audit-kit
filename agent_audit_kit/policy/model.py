"""An org policy file (`schemaVersion: policy-v1`), read into an `OrgPolicy`.

```yaml
schemaVersion: policy-v1
name: acme-platform
defaults:                 # .agent-audit-kit.yml keys; a repository may change them
  severity: low
floor:                    # a repository's config or a flag may only make these stricter
  fail-on: high
  severity: medium        # the reporting floor may not be raised above this
  max-feed-age: 7
  fail-on-stale-feed: true
  allow-scanner-failure: false
  include-advisory: false # true forces advisory findings into the report
  locked-rules: [AAK-MCP-001, "AAK-SECRET-*"]
  allowed-ignore-paths: ["vendor/**"]
  repo-may-lower-severity: false
  waivers: {max-days: 90, forbid-rules: ["AAK-SECRET-*"]}
severity-overrides: {AAK-HOOK-004: medium}
servers:  {allow: ["npm:@modelcontextprotocol/server-*"], deny: ["npm:local-commander-agent"]}
hosts:    {allow: ["*.acme.internal"], deny: ["*.ngrok.io"]}
packages: {allow: [], deny: ["pypi:litellm==1.107.0", "npm:event-stream"]}
```

`parse_policy` refuses anything else with a `PolicyError` naming the key, so a
typo cannot quietly weaken a floor. An unknown rule id (in `locked-rules`,
`forbid-rules` or `severity-overrides`) is not an error here: `aak policy
validate` refuses it and `aak scan` warns, since a rule may be newer than the
release reading the policy. A policy has no `extends`: one level only, so a
chain or a loop of policies cannot be written.

What a policy cannot do: name custom rule files (`custom-rules`, a waiver or a
baseline in `defaults`). Those belong to the repository and resolve inside it;
custom rules only add findings, so they cannot loosen a floor either. A policy's
`locked-rules` and `severity-overrides` may name a custom rule's `CUSTOM-` id,
which then applies in every repository that loads that rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from agent_audit_kit.policy.patterns import (
    KINDS,
    MAX_PATTERNS,
    PackageEntry,
    PatternError,
    PatternList,
    parse_package,
)

__all__ = [
    "FAIL_ON_STRICTNESS",
    "Floor",
    "Lists",
    "OrgPolicy",
    "POLICY_SCHEMA_VERSION",
    "PackageLists",
    "PolicyError",
    "RULE_PATTERN_RE",
    "parse_policy",
    "rule_pattern_matches",
]

#: The value of a policy's `schemaVersion`.
POLICY_SCHEMA_VERSION = "policy-v1"

#: `fail-on` values from the loosest to the strictest.
FAIL_ON_STRICTNESS: tuple[str, ...] = ("none", "critical", "high", "medium", "low")
_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_TOP_KEYS = frozenset({
    "schemaVersion", "name", "description", "defaults", "floor", "severity-overrides",
    "servers", "hosts", "packages",
})
_FLOOR_KEYS = frozenset({
    "fail-on", "severity", "max-feed-age", "fail-on-stale-feed", "allow-scanner-failure", "include-advisory",
    "locked-rules", "allowed-ignore-paths", "repo-may-lower-severity", "waivers",
})
_WAIVER_KEYS = frozenset({"max-days", "forbid-rules"})
#: `defaults` keys a policy may not set: each belongs to the repository.
_REPO_ONLY_DEFAULTS: dict[str, str] = {
    "custom-rules": "custom rule files resolve inside the scanned repository",
    "waivers": "a waiver accepts one repository's finding; the floor's `waivers` bounds them",
    "baseline": "a baseline records one repository's findings",
    "extends": "a policy has no `extends`: one level only",
    "severity-overrides": "write them at the top level of the policy",
}
_HINTS = {
    "extends": "a policy cannot extend another: one level only",
    "schema": "the key is `schemaVersion: policy-v1`",
    "require-owner": "every waiver already needs an owner",
}
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RULE_PATTERN_RE = re.compile(r"[A-Z][A-Z0-9-]*\*?")


class PolicyError(ValueError):
    """A policy `aak scan` cannot use; the message names the policy and the key."""


@dataclass(frozen=True)
class WaiverFloor:
    max_days: int | None = None
    forbid_rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class Floor:
    """What a repository's config or a flag may only make stricter. None (or an
    empty tuple) leaves a setting unbounded."""

    fail_on: str | None = None
    severity: str | None = None
    max_feed_age: int | None = None
    fail_on_stale_feed: bool = False
    allow_scanner_failure: bool | None = None
    include_advisory: bool = False
    locked_rules: tuple[str, ...] = ()
    allowed_ignore_paths: tuple[str, ...] | None = None
    repo_may_lower_severity: bool = False
    waivers: WaiverFloor = field(default_factory=WaiverFloor)


@dataclass
class Lists:
    allow: PatternList = field(default_factory=PatternList)
    deny: PatternList = field(default_factory=PatternList)

    def __bool__(self) -> bool:
        return bool(self.allow) or bool(self.deny)


@dataclass(frozen=True)
class PackageLists:
    allow: tuple[PackageEntry, ...] = ()
    deny: tuple[PackageEntry, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.allow) or bool(self.deny)


@dataclass
class OrgPolicy:
    """A parsed policy and where it came from.

    Attributes:
        name: Its `name`.
        source: Where it was read, as reports show it: a path, or a URL without
            its query or fragment.
        sha256: The SHA-256 of the file's bytes.
        defaults: `.agent-audit-kit.yml` keys under the repository's own config.
        floor: The floor.
        severity_overrides: Rule id or `PREFIX-*` -> severity name.
        servers, hosts, packages: The allow and deny lists.
        unknown_rules: Rule ids and patterns no rule this run knows matches,
            each with where the policy names it.
        from_operator: False when the scanned repository's `extends` named it;
            such a policy turns on no command-line switch (`merge.operator_settings`).
    """

    name: str
    source: str
    sha256: str
    defaults: dict[str, Any] = field(default_factory=dict)
    floor: Floor = field(default_factory=Floor)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    servers: Lists = field(default_factory=Lists)
    hosts: Lists = field(default_factory=Lists)
    packages: PackageLists = field(default_factory=PackageLists)
    unknown_rules: list[str] = field(default_factory=list)
    from_operator: bool = True

    @property
    def has_lists(self) -> bool:
        """Whether any allow or deny list holds an entry (else AAK-ORGPOLICY-* report nothing)."""
        return bool(self.servers) or bool(self.hosts) or bool(self.packages)

    @property
    def label(self) -> str:
        """How a stderr line names it: `policy acme-platform (sha256 1a2b3c4d)`."""
        return f"policy {self.name} (sha256 {self.sha256[:8]})"


def rule_pattern_matches(pattern: str, rule_id: str) -> bool:
    """Whether a rule id or `PREFIX-*` pattern (a `*` only at the end) names `rule_id`."""
    if pattern.endswith("*"):
        return rule_id.startswith(pattern[:-1])
    return rule_id == pattern


def _known_rule_ids() -> set[str]:
    from agent_audit_kit.rules.builtin import all_rule_ids
    from agent_audit_kit.rules.lookup import current

    return set(all_rule_ids()) | {rule.rule_id for rule in current()}


def parse_policy(data: object, *, source: str, sha256: str) -> OrgPolicy:
    """The policy in a parsed YAML document.

    Raises:
        PolicyError: a document that is not a `policy-v1` mapping, an unknown
            key, a value of the wrong type, a list over `MAX_PATTERNS`, or a
            pattern the lists cannot use.
    """
    where = f"policy {source}"
    if not isinstance(data, dict):
        raise PolicyError(f"{where}: a policy is a mapping with `schemaVersion: {POLICY_SCHEMA_VERSION}`")
    _no_unknown(data, _TOP_KEYS, where)
    if data.get("schemaVersion") != POLICY_SCHEMA_VERSION:
        raise PolicyError(f"{where}: schemaVersion must be {POLICY_SCHEMA_VERSION} (got {data.get('schemaVersion')!r})")
    name = data.get("name")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise PolicyError(f"{where}: name must be 1 to 64 letters, digits, `.`, `_` or `-` (got {name!r})")
    known = _known_rule_ids()
    unknown: list[str] = []
    try:
        policy = OrgPolicy(
            name=name,
            source=source,
            sha256=sha256,
            defaults=_defaults(data.get("defaults"), where),
            floor=_floor(data.get("floor"), where, known, unknown),
            severity_overrides=_overrides(data.get("severity-overrides"), f"{where} severity-overrides", known, unknown),
            servers=_lists(data.get("servers"), f"{where} servers", KINDS),
            hosts=_lists(data.get("hosts"), f"{where} hosts", ("host",), bare="host"),
            packages=_packages(data.get("packages"), f"{where} packages"),
        )
    except PatternError as exc:
        raise PolicyError(str(exc)) from None
    policy.unknown_rules = unknown
    return policy


def _no_unknown(mapping: dict[Any, Any], allowed: frozenset[str], where: str) -> None:
    extra = sorted(str(k) for k in mapping if k not in allowed)
    if extra:
        hints = [f"{key}: {_HINTS[key]}" for key in extra if key in _HINTS]
        tail = f" ({'; '.join(hints)})" if hints else ""
        raise PolicyError(f"{where}: unknown key(s) {', '.join(extra)}; it takes {', '.join(sorted(allowed))}{tail}")


def _mapping(raw: object, where: str) -> dict[Any, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a mapping")
    return raw


def _defaults(raw: object, where: str) -> dict[str, Any]:
    from agent_audit_kit.commands._config_keys import file_keys, policy_keys

    defaults = _mapping(raw, f"{where} defaults")
    for key in defaults:
        name = str(key)
        if name in _REPO_ONLY_DEFAULTS:
            raise PolicyError(f"{where} defaults: {name} cannot be set by a policy: {_REPO_ONLY_DEFAULTS[name]}")
        if name not in file_keys() and name not in policy_keys():
            raise PolicyError(f"{where} defaults: {name} is not a key of .agent-audit-kit.yml")
    return {str(k): v for k, v in defaults.items()}


def _choice(raw: dict[Any, Any], key: str, choices: tuple[str, ...], where: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if value not in choices:
        raise PolicyError(f"{where}: {key} must be one of {', '.join(choices)} (got {value!r})")
    return str(value)


def _bool(raw: dict[Any, Any], key: str, where: str) -> bool | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise PolicyError(f"{where}: {key} must be true or false (got {value!r})")
    return value


def _days(raw: dict[Any, Any], key: str, where: str) -> int | None:
    value = raw.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(f"{where}: {key} must be a whole number of days, 1 or more (got {value!r})")
    return value


def _rule_list(raw: object, where: str, known: set[str], unknown: list[str]) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(r, str) for r in raw):
        raise PolicyError(f"{where} must be a list of rule ids or `PREFIX-*` patterns")
    if len(raw) > MAX_PATTERNS:
        raise PolicyError(f"{where} holds {len(raw)} entries; a list holds at most {MAX_PATTERNS:,}")
    for entry in raw:
        _check_rule(entry, where, known, unknown)
    return tuple(raw)


def _check_rule(entry: str, where: str, known: set[str], unknown: list[str]) -> None:
    if not RULE_PATTERN_RE.fullmatch(entry):
        raise PolicyError(f"{where}: {entry!r} is not a rule id or a `PREFIX-*` pattern")
    if entry.startswith("CUSTOM-"):
        return  # a repository's rule file defines it; `aak scan` says when none did
    named = entry in known if not entry.endswith("*") else any(r.startswith(entry[:-1]) for r in known)
    if not named:
        unknown.append(f"{where}: {entry}")


def _floor(raw: object, where: str, known: set[str], unknown: list[str]) -> Floor:
    from agent_audit_kit.commands._config_keys import FAIL_ON_CHOICES

    floor = _mapping(raw, f"{where} floor")
    at = f"{where} floor"
    _no_unknown(floor, _FLOOR_KEYS, at)
    waivers = _mapping(floor.get("waivers"), f"{at} waivers")
    _no_unknown(waivers, _WAIVER_KEYS, f"{at} waivers")
    ignore = floor.get("allowed-ignore-paths")
    if ignore is not None and (not isinstance(ignore, list) or not all(isinstance(p, str) and p for p in ignore)):
        raise PolicyError(f"{at}: allowed-ignore-paths must be a list of path globs")
    if ignore is not None and len(ignore) > MAX_PATTERNS:
        raise PolicyError(f"{at}: allowed-ignore-paths holds {len(ignore)} entries; at most {MAX_PATTERNS:,}")
    return Floor(
        fail_on=_choice(floor, "fail-on", tuple(FAIL_ON_CHOICES), at),
        severity=_choice(floor, "severity", _SEVERITIES, at),
        max_feed_age=_days(floor, "max-feed-age", at),
        fail_on_stale_feed=_bool(floor, "fail-on-stale-feed", at) is True,
        allow_scanner_failure=_bool(floor, "allow-scanner-failure", at),
        include_advisory=_bool(floor, "include-advisory", at) is True,
        locked_rules=_rule_list(floor.get("locked-rules"), f"{at} locked-rules", known, unknown),
        allowed_ignore_paths=tuple(ignore) if ignore is not None else None,
        repo_may_lower_severity=_bool(floor, "repo-may-lower-severity", at) is True,
        waivers=WaiverFloor(
            max_days=_days(waivers, "max-days", f"{at} waivers"),
            forbid_rules=_rule_list(waivers.get("forbid-rules"), f"{at} waivers forbid-rules", known, unknown),
        ),
    )


def _overrides(raw: object, where: str, known: set[str], unknown: list[str]) -> dict[str, str]:
    overrides = _mapping(raw, where)
    if len(overrides) > MAX_PATTERNS:
        raise PolicyError(f"{where} holds {len(overrides)} entries; at most {MAX_PATTERNS:,}")
    out: dict[str, str] = {}
    for key, value in overrides.items():
        if not isinstance(key, str):
            raise PolicyError(f"{where}: {key!r} is not a rule id or a `PREFIX-*` pattern")
        _check_rule(key, where, known, unknown)
        if value not in _SEVERITIES:
            raise PolicyError(f"{where}: {key} must map to one of {', '.join(_SEVERITIES)} (got {value!r})")
        out[key] = str(value)
    return out


def _lists(raw: object, where: str, kinds: tuple[str, ...], bare: str = "") -> Lists:
    lists = _mapping(raw, where)
    _no_unknown(lists, frozenset({"allow", "deny"}), where)
    return Lists(
        allow=PatternList.parse(lists.get("allow"), f"{where}.allow", kinds, bare),
        deny=PatternList.parse(lists.get("deny"), f"{where}.deny", kinds, bare),
    )


def _packages(raw: object, where: str) -> PackageLists:
    lists = _mapping(raw, where)
    _no_unknown(lists, frozenset({"allow", "deny"}), where)
    out: dict[str, tuple[PackageEntry, ...]] = {}
    for key in ("allow", "deny"):
        entries = lists.get(key)
        if entries is None:
            out[key] = ()
            continue
        if not isinstance(entries, list):
            raise PolicyError(f"{where}.{key} must be a list of package entries")
        if len(entries) > MAX_PATTERNS:
            raise PolicyError(f"{where}.{key} holds {len(entries)} entries; a list holds at most {MAX_PATTERNS:,}")
        out[key] = tuple(parse_package(e, f"{where}.{key}[{i}]") for i, e in enumerate(entries))
    return PackageLists(allow=out["allow"], deny=out["deny"])
