"""Severity overrides: the policy's `severity-overrides`, then the repository's.

Each key is a rule id or a `PREFIX-*` pattern, each value a severity name. For
one finding the policy's entry applies first, then the repository's: an exact id
beats a pattern, and a longer prefix beats a shorter one. While a policy is in
force and its floor does not set `repo-may-lower-severity: true`, a repository's
entry may only raise a severity; an entry that would lower one is skipped, with a
note. Without a policy a repository's entries apply as written.

`aak scan` applies them once every finding is in and after the advisory tier,
before the score and the gate (`commands/_policy_scan.apply`), to open and
suppressed findings alike. The engine's stand-downs ran on the registry's
severities and are not run again, so the findings a scan reports do not depend on
an override; only their level does. A finding that records an incomplete run
(`models.INCOMPLETE_RULE_IDS`) keeps its severity. An overridden finding keeps the
registry's level in `original_severity` (`originalSeverity` in JSON and SARIF).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from agent_audit_kit.models import INCOMPLETE_RULE_IDS, Finding, Severity

__all__ = ["SEVERITY_BY_NAME", "apply_severity_overrides", "check_overrides", "lookup"]

SEVERITY_BY_NAME: dict[str, Severity] = {s.value: s for s in Severity}


def lookup(overrides: Mapping[str, str], rule_id: str) -> str | None:
    """The severity name `overrides` gives `rule_id`: its exact entry, else the
    longest `PREFIX-*` entry that matches, else None."""
    exact = overrides.get(rule_id)
    if exact is not None:
        return exact
    best: tuple[int, str] | None = None
    for key, value in overrides.items():
        if key.endswith("*") and rule_id.startswith(key[:-1]) and (best is None or len(key) > best[0]):
            best = (len(key), value)
    return best[1] if best else None


def check_overrides(raw: object, where: str) -> dict[str, str]:
    """A config's `severity-overrides` value, validated.

    Raises:
        ValueError: not a mapping of rule ids or `PREFIX-*` patterns to severity names.
    """
    from agent_audit_kit.policy.model import RULE_PATTERN_RE

    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"{where} must map rule ids to severities (critical, high, medium, low, info)")
    out: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not RULE_PATTERN_RE.fullmatch(key):
            raise ValueError(f"{where}: {key!r} is not a rule id or a `PREFIX-*` pattern")
        if value not in SEVERITY_BY_NAME:
            raise ValueError(f"{where}: {key} must map to one of critical, high, medium, low, info (got {value!r})")
        out[key] = str(value)
    return out


def apply_severity_overrides(
    findings: Iterable[Finding],
    org: Mapping[str, str],
    repo: Mapping[str, str],
    *,
    repo_may_lower: bool,
) -> tuple[int, list[str]]:
    """Set each finding's overridden severity in place.

    Args:
        findings: Open and suppressed findings.
        org: The policy's overrides ({} without a policy).
        repo: The repository's overrides.
        repo_may_lower: Whether a repository entry may lower a severity (True
            without a policy).

    Returns:
        How many findings changed, and one note per repository entry skipped
        because it would have lowered a severity.
    """
    changed = 0
    skipped: dict[str, None] = {}
    for finding in findings:
        if finding.rule_id in INCOMPLETE_RULE_IDS:
            continue
        level = finding.original_severity or finding.severity
        named = lookup(org, finding.rule_id)
        if named is not None:
            level = SEVERITY_BY_NAME[named]
        mine = lookup(repo, finding.rule_id)
        if mine is not None:
            wanted = SEVERITY_BY_NAME[mine]
            if repo_may_lower or wanted >= level:
                level = wanted
            else:
                skipped.setdefault(
                    f"severity-overrides {finding.rule_id}: {mine} would lower {level.value}; under the org policy "
                    "a repository's override may only raise a severity", None,
                )
        if level != finding.severity:
            if finding.original_severity is None:
                finding.original_severity = finding.severity
            finding.severity = level
            changed += 1
    return changed, list(skipped)
