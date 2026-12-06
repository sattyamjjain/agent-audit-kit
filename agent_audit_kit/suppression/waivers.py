"""`waivers` in `.agent-audit-kit.yml`: accepted findings with an owner and an end date.

```yaml
waivers:
  - rule: AAK-MCP-009            # required, a registered rule id
    path: .mcp.json              # optional: a path, a directory ending in "/", or a glob
    fingerprint: "3f2a9c41d07e"  # optional: 12 to 64 hex characters, a prefix of the finding's fingerprint
    reason: Internal gateway, approved in SEC-1234   # required
    owner: platform-security@example.com            # required
    expires: 2027-03-31          # required, YYYY-MM-DD, valid through that day (UTC)
    ticket: SEC-1234             # optional
```

A waiver with only `rule` waives that rule everywhere, with an owner and a date,
which is what `exclude-rules` cannot say. `fingerprint` is the value the JSON
report writes per finding and SARIF writes as `primaryLocationLineHash`: it
follows the flagged line when code above it moves and changes when the line
itself changes, so editing a waived line reopens its finding.

Every waiver needs `expires`, because a waiver without an end date is a
permanent ignore nobody revisits. Past that day the waiver stops suppressing:
its findings are reported again, each carrying the expired waiver as a rejected
suppression, and an active waiver for the same finding still wins.

A malformed entry is an error that names the entry (`aak scan` exits 2), since
the file can come with a repository and a typo would otherwise hide nothing or
everything without a word.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from typing import Any, Callable

from agent_audit_kit.models import INCOMPLETE_RULE_IDS

__all__ = ["Waiver", "normalize_path", "parse_waivers"]

_REQUIRED = ("rule", "reason", "owner", "expires")
_KNOWN = frozenset(_REQUIRED + ("path", "fingerprint", "ticket"))
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{12,64}")
_GLOB_CHARS = frozenset("*?[")


def normalize_path(file_path: str) -> str:
    """A finding's or a waiver's path with `/` separators and no leading `./`."""
    text = file_path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


@dataclass(frozen=True)
class Waiver:
    """One validated entry of `waivers`, numbered from 0 in file order."""

    index: int
    rule: str
    reason: str
    owner: str
    expires: date
    path: str = ""
    fingerprint: str = ""
    ticket: str = ""
    source: str = ".agent-audit-kit.yml"

    @property
    def label(self) -> str:
        """Where the waiver is written, e.g. ``.agent-audit-kit.yml waivers[2]``."""
        return f"{self.source} waivers[{self.index}]"

    def active(self, today: date) -> bool:
        """Valid through the `expires` day itself."""
        return today <= self.expires

    def matches(self, rule_id: str, file_path: str, fingerprint: Callable[[], str]) -> bool:
        """Whether this waiver covers a finding; the fingerprint is computed only when needed."""
        if rule_id != self.rule:
            return False
        if self.path and not _path_matches(self.path, normalize_path(file_path)):
            return False
        return not self.fingerprint or fingerprint().startswith(self.fingerprint)


def _path_matches(pattern: str, file_path: str) -> bool:
    if pattern.endswith("/"):
        return file_path.startswith(pattern)
    if _GLOB_CHARS.intersection(pattern):
        return fnmatchcase(file_path, pattern)
    return file_path == pattern


def parse_waivers(raw: object, source: str = ".agent-audit-kit.yml") -> tuple[Waiver, ...]:
    """Validate the config's `waivers` value.

    Raises:
        ValueError: naming the entry, for a value that is not a list, an entry
            that is not a mapping, a missing or unknown key, a date that is not
            YYYY-MM-DD, a rule id the registry does not hold (a retired one says
            when it left), or a fingerprint that is not 12 to 64 lowercase hex.
    """
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"{source}: waivers must be a list of entries, not {type(raw).__name__}")
    return tuple(_parse_one(entry, index, source) for index, entry in enumerate(raw))


def _parse_one(entry: object, index: int, source: str) -> Waiver:
    where = f"{source} waivers[{index}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{where}: each waiver must be a mapping with rule, reason, owner and expires")
    unknown = sorted(str(key) for key in entry if key not in _KNOWN)
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}; a waiver takes {', '.join(sorted(_KNOWN))}")
    missing = [key for key in _REQUIRED if entry.get(key) in (None, "")]
    if missing:
        raise ValueError(f"{where}: missing {', '.join(missing)} (rule, reason, owner and expires are required)")
    return Waiver(
        index=index,
        rule=_rule(entry["rule"], where),
        reason=_text(entry, "reason", where),
        owner=_text(entry, "owner", where),
        expires=_expires(entry["expires"], where),
        path=normalize_path(_text(entry, "path", where)) if entry.get("path") not in (None, "") else "",
        fingerprint=_fingerprint(entry.get("fingerprint"), where),
        ticket=_ticket(entry.get("ticket"), where),
        source=source,
    )


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}: {key} must be a non-empty string")
    return value.strip()


def _rule(value: object, where: str) -> str:
    from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS
    from agent_audit_kit.rules.lookup import lookup

    if not isinstance(value, str):
        raise ValueError(f"{where}: rule must be a rule id such as AAK-MCP-009")
    if value in INCOMPLETE_RULE_IDS:
        raise ValueError(f"{where}: {value} records a scan that did not finish and cannot be waived")
    if lookup(value) is not None:
        return value
    retired = RETIRED_RULE_IDS.get(value)
    if retired is not None:
        raise ValueError(f"{where}: {value} was retired in {retired.last_release} and no longer reports anything")
    raise ValueError(f"{where}: {value} is not a rule id this release knows")


def _expires(value: object, where: str) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, str) and _DATE_RE.fullmatch(value.strip()):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise ValueError(f"{where}: expires must be a date written YYYY-MM-DD (got {value!r})")


def _fingerprint(value: object, where: str) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise ValueError(
            f"{where}: fingerprint must be a quoted string (YAML reads {value!r} as a "
            f"{type(value).__name__}); write it in quotes"
        )
    if not _FINGERPRINT_RE.fullmatch(value):
        raise ValueError(f"{where}: fingerprint must be 12 to 64 lowercase hex characters (got {value!r})")
    return value


def _ticket(value: object, where: str) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"{where}: ticket must be a string")
    return str(value).strip()
