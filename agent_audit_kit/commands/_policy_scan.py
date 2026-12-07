"""The org-policy steps of `aak scan`, kept out of `_run_scan`'s body.

`load` reads the policy before the scan (`policy.source.chosen_source`): from
`--org-policy`, `AAK_ORG_POLICY` or the config's `extends`, checked against
`--require-policy-sha256`. The other steps run where `_run_scan` decides each
setting: `clamp_settings` after the command line and the config are merged,
`clamp_lists` once the rule and path lists are parsed, `clamp_suppressions`
before the suppression step, and `apply` after the advisory tier and before the
score and the gate (R35's order: suppressions, the advisory filter, severity
overrides, the score, the gate). Every change the floor makes prints one line on
stderr.

A policy file the capped reader refuses does not stop the scan: the scan runs
without it and files AAK-INTERNAL-SCANNER-FAIL against the file
(`refused_findings`), so the run is INCOMPLETE and exits 1 unless
`--allow-scanner-failure`. Any other problem with the policy exits 2 before the
scan.

Every other report path runs under the same policy through the same steps, so no
two surfaces disagree on a finding's severity or on what a repository may turn
off: `for_project` loads it (`AAK_ORG_POLICY`, else the config's `extends`; a URL
only from the cache), and `settle` applies to a finished result what `aak scan`
applies between the scan and its report (`aak score` and its badge, `aak
notify`, `aak report`, `aak evidence`, the language server's folder diagnostics,
the MCP server's `aak_scan_project`). `commands.check_file.configured_check`, the
one path for `aak check-file`, `scan --stdin`, the language server's buffers, the
MCP server's `aak_check_config` and the config-gate hooks, applies them around
`fastpath.check_file`; `aak diff --fail-on-new` takes the floor's `fail-on`
(`diff_threshold`).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.models import Finding, ScanResult
from agent_audit_kit.policy import merge
from agent_audit_kit.policy.model import OrgPolicy, PolicyError, rule_pattern_matches
from agent_audit_kit.policy.overrides import apply_severity_overrides, check_overrides
from agent_audit_kit.policy.source import PolicyRefused, checked_sha256, chosen_source, load_policy
from agent_audit_kit.suppression import SuppressionSettings, utc_today

__all__ = [
    "PolicyRun",
    "apply",
    "clamp_lists",
    "clamp_settings",
    "clamp_suppressions",
    "diff_threshold",
    "for_project",
    "include_advisory",
    "hidden_rules",
    "load",
    "quiet_project",
    "refused_findings",
    "settle",
]


@dataclass
class PolicyRun:
    """The org policy of one scan and what it has changed so far."""

    policy: OrgPolicy | None = None
    repo_overrides: dict[str, str] = field(default_factory=dict)
    locked: frozenset[str] = frozenset()
    clamps: int = 0
    refused: dict[str, str] = field(default_factory=dict)
    config_name: str = ".agent-audit-kit.yml"
    #: `scan` parameter -> where its value came from (`policy.merge.SOURCES`).
    sources: dict[str, str] = field(default_factory=dict)
    #: Where its notes and clamp lines go: stderr for a command, nowhere for a
    #: library path whose stdout and stderr are a protocol (the language server,
    #: the MCP server, the hooks).
    echo: Callable[[str], None] | None = None

    def say(self, line: str) -> None:
        if self.echo is not None:
            self.echo(line)


def _echo(line: str) -> None:
    click.echo(line, err=True)


def _known_rule_ids() -> set[str]:
    from agent_audit_kit.rules.builtin import all_rule_ids
    from agent_audit_kit.rules.lookup import current

    return set(all_rule_ids()) | {rule.rule_id for rule in current()}


def load(
    config: dict[str, Any],
    project_root: Path,
    *,
    org_policy: str | None,
    config_path: str | None,
    allow_fetch: bool,
    require_sha256: str | None,
    echo: Callable[[str], None] | None = _echo,
) -> PolicyRun:
    """Read the policy this scan runs under, and the config's own overrides.

    Raises:
        PolicyError: a policy that cannot be used, or one whose SHA-256 is not
            `--require-policy-sha256`'s (none in force counts as a mismatch).
        ValueError: a malformed `severity-overrides` in the config.
    """
    name = config_path or ".agent-audit-kit.yml"
    run = PolicyRun(repo_overrides=check_overrides(config.get("severity-overrides"), f"severity-overrides in {name}"),
                    config_name=name, echo=echo)
    source, notes = chosen_source(org_policy, config, project_root=project_root, config_path=config_path)
    for note in notes:
        run.say(f"Note: {note}")
    if source is not None:
        try:
            run.policy = load_policy(source, allow_fetch=allow_fetch)
        except PolicyRefused as exc:
            run.refused[exc.shown] = f"the org policy was not read: {exc.reason}"
            run.say(f"Warning: the org policy {exc.shown} was refused ({exc.reason}); this scan runs without it "
                    "and is INCOMPLETE")
    if require_sha256 is not None:
        wanted = checked_sha256(require_sha256)
        held = run.policy.sha256 if run.policy is not None else None
        if held != wanted:
            raise PolicyError(
                f"--require-policy-sha256 {wanted} does not match the policy in force "
                f"({'none' if held is None else held}); the scan stops here"
            )
    known = _known_rule_ids()
    if run.policy is not None:
        for where in run.policy.unknown_rules:
            run.say(f"Warning: {where} names no rule this release knows, so it applies to nothing")
        run.locked = merge.locked_rule_ids(run.policy, known)
    for key in run.repo_overrides:
        if not any(rule_pattern_matches(key, rule_id) for rule_id in known):
            run.say(f"Warning: severity-overrides in {name}: {key} names no rule this release knows")
    return run


def for_project(
    project_root: Path, config: dict[str, Any] | None = None, *, config_path: str | None = None,
    echo: Callable[[str], None] | None = _echo,
) -> PolicyRun:
    """The org policy a report path other than `aak scan` runs under: `AAK_ORG_POLICY`,
    else the config's `extends`, loaded by `load`. Nothing is downloaded (a URL is
    read from the cache) and no hash is required: those are `aak scan`'s flags.

    Raises:
        PolicyError, ValueError: as `load` does.
    """
    from agent_audit_kit.commands._common import _load_config

    loaded = _load_config(config_path, project_root) if config is None else config
    return load(loaded, project_root, org_policy=None, config_path=config_path, allow_fetch=False,
                require_sha256=None, echo=echo)


def quiet_project(project_root: Path, config: dict[str, Any] | None = None) -> PolicyRun:
    """`for_project` for a path that reports but cannot stop on a policy error (the
    language server's folder diagnostics, the session summary): silent, and a
    policy that cannot be used leaves an empty run, so every finding keeps the
    rule's severity and nothing is hidden by it."""
    try:
        return for_project(project_root, config, echo=None)
    except Exception:  # noqa: BLE001 - a broken policy or config changes nothing here (the safe direction)
        return PolicyRun()


def hidden_rules(run: PolicyRun, config: dict[str, Any], rules: list[str] | None = None) -> frozenset[str]:
    """The advisory-tier rules a report leaves out (`rules.tiers.config_hidden_rules`)
    under the policy's defaults and its floor's `include-advisory`."""
    from agent_audit_kit.rules.tiers import config_hidden_rules

    return config_hidden_rules(merge.layered_config(config, run.policy), include=include_advisory(run, False),
                               rules=rules)


def include_advisory(run: PolicyRun, asked: bool) -> bool:
    """`--include-advisory` as the floor leaves it: on when the floor sets `include-advisory: true`."""
    return asked or (run.policy is not None and run.policy.floor.include_advisory)


def settle(run: PolicyRun, result: ScanResult, project_root: Path, config: dict[str, Any], *,
           include: bool = False, rules: list[str] | None = None, suppress: bool = True) -> None:
    """What `aak scan` applies between the scan and its report, on another path's
    result, in `aak scan`'s order: a refused policy file's finding, the project's
    suppressions with the floor's locked rules and waiver bounds, the advisory tier
    (the floor may force it visible), then the severity overrides and provenance.

    Raises:
        ValueError: a malformed suppression config.
    """
    from agent_audit_kit.rules.tiers import hide_for_config
    from agent_audit_kit.suppression import apply_project_suppressions

    result.findings.extend(refused_findings(run, project_root))
    if suppress:
        apply_project_suppressions(result, project_root, adjust=lambda settings: clamp_suppressions(run, settings))
    hide_for_config(result, merge.layered_config(config, run.policy), include=include_advisory(run, include),
                    rules=rules)
    apply(run, result)


def diff_threshold(run: PolicyRun, fail_on_new: bool) -> str | None:
    """The severity at or above which `aak diff` fails on a new result: every new one
    (`"info"`) with `--fail-on-new`, else the floor's `fail-on`, which a CI file that
    leaves the flag out cannot loosen; None when nothing fails it."""
    if fail_on_new:
        return "info"
    floor = run.policy.floor.fail_on if run.policy is not None else None
    if floor is None or floor == "none":
        return None
    if run.policy is not None:
        run.say(f"{run.policy.label}: aak diff fails on new results at or above {floor} (the floor's fail-on)")
        run.clamps += 1
    return floor


def _report(run: PolicyRun, clamps: list[merge.Clamp]) -> None:
    if run.policy is None:
        return
    for clamp in clamps:
        run.say(clamp.line(run.policy))
    run.clamps += len(clamps)


def clamp_settings(
    run: PolicyRun, repo_config: dict[str, Any], merged: dict[str, Any], merged_from: dict[str, str],
    *, allow_scanner_failure: bool,
) -> bool:
    """Hold `merged` to the floor in place; returns `--allow-scanner-failure` as the
    floor leaves it. `merged_from` is what `_apply_config_defaults(sources=...)` recorded."""
    if run.policy is None:
        return allow_scanner_failure
    sources = merge.setting_sources(repo_config, merged_from)
    allowed, clamps = merge.clamp_settings(
        merged, sources, run.policy, allow_scanner_failure=allow_scanner_failure, config_name=run.config_name,
    )
    run.sources = sources
    _report(run, clamps)
    return allowed


def clamp_lists(
    run: PolicyRun, rules: list[str] | None, exclude_rules: list[str] | None, ignore_paths: list[str] | None,
) -> tuple[list[str] | None, list[str] | None, list[str] | None]:
    """`--rules`, `--exclude-rules` and the ignored paths as the floor leaves them."""
    if run.policy is None:
        return rules, exclude_rules, ignore_paths
    rules, exclude_rules, ignore_paths, clamps = merge.clamp_rules(
        rules, exclude_rules, ignore_paths, run.policy, run.locked, run.sources, config_name=run.config_name,
    )
    _report(run, clamps)
    return rules, exclude_rules, ignore_paths


def clamp_suppressions(run: PolicyRun, settings: SuppressionSettings) -> SuppressionSettings:
    """The suppression settings with the floor's waiver bounds and locked rules applied."""
    if run.policy is None:
        return settings
    waivers, clamps = merge.clamp_waivers(settings.waivers, run.policy, run.locked, settings.today or utc_today())
    _report(run, clamps)
    return dataclasses.replace(settings, waivers=waivers, locked=run.locked)


def refused_findings(run: PolicyRun, project_root: Path) -> list[Finding]:
    """AAK-INTERNAL-SCANNER-FAIL for a policy file the capped reader refused."""
    if not run.refused:
        return []
    from agent_audit_kit.engine import ORG_POLICY_SCANNER, _refused_file_findings

    return _refused_file_findings(ORG_POLICY_SCANNER, run.refused, project_root)


def apply(run: PolicyRun, result: ScanResult) -> None:
    """Severity overrides, then the policy's provenance on the result."""
    org = run.policy.severity_overrides if run.policy is not None else {}
    may_lower = run.policy is None or run.policy.floor.repo_may_lower_severity
    changed = 0
    if org or run.repo_overrides:
        changed, skipped = apply_severity_overrides(
            [*result.findings, *result.suppressed], org, run.repo_overrides, repo_may_lower=may_lower,
        )
        for note in skipped:
            run.say(f"Note: {note}")
    if run.policy is not None:
        result.policy = {
            "name": run.policy.name,
            "source": run.policy.source,
            "sha256": run.policy.sha256,
            "clamps": str(run.clamps),
            "overrides": str(changed),
        }
