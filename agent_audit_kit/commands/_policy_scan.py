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

The root config's `rules`, `exclude-rules` and `ignore-paths` reach each of those
whole-project paths through `config_lists`, `aak scan`'s own merge held to the
floor, so a report path that takes no flags still scans what `aak scan` scans.

Nested `.agent-audit-kit.yml` files (`config_tree`) ride on the same run, so
every one of those paths gives a file below one the same answer: `walk_tree`
(a whole-project path) or `tree_for_paths` (a one-file check) reads them and
`attach_tree` holds their lists to the floor; `drop_filter` is what each path
passes `run_scan` so a nested `exclude-rules` or `ignore-paths` drops findings
where the root's would; `clamp_suppressions` adds their waivers and
`inline-suppressions`; `hide` applies the advisory tier by subtree; `apply`
lays their severity overrides over the root's and names the governing config,
owner and business unit on each finding; and `refused_findings` reports a nested
config the capped reader refused.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from agent_audit_kit.models import Finding, ScanResult
from agent_audit_kit.policy import merge
from agent_audit_kit.policy.model import OrgPolicy, PolicyError, rule_pattern_matches
from agent_audit_kit.policy.overrides import apply_severity_overrides, check_overrides
from agent_audit_kit.policy.source import PolicyRefused, checked_sha256, chosen_source, load_policy
from agent_audit_kit.suppression import SuppressionSettings, utc_today

if TYPE_CHECKING:
    from agent_audit_kit.config_tree import ConfigTree

__all__ = [
    "PolicyRun",
    "apply",
    "attach_tree",
    "clamp_lists",
    "config_lists",
    "clamp_settings",
    "clamp_suppressions",
    "diff_threshold",
    "drop_filter",
    "for_project",
    "hide",
    "include_advisory",
    "hidden_rules",
    "load",
    "quiet_project",
    "refused_findings",
    "settle",
    "tree_for_paths",
    "walk_tree",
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
    #: The nested configs below the root (`attach_tree`), None when not read.
    tree: ConfigTree | None = None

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
        from agent_audit_kit.commands._config_keys import policy_keys

        for key in policy_keys():
            if key in run.policy.defaults and not run.policy.from_operator:
                run.say(f"Note: {run.policy.label}: {key} in its defaults is ignored, because the repository's own "
                        f"extends names the policy; pass --{key}, or name the policy with --org-policy or "
                        "AAK_ORG_POLICY")
        for where in run.policy.unknown_rules:
            run.say(f"Warning: {where} names no rule this release knows, so it applies to nothing")
        run.locked = merge.locked_rule_ids(run.policy, known)
    for key in run.repo_overrides:
        if not any(rule_pattern_matches(key, rule_id) for rule_id in known):
            run.say(f"Warning: severity-overrides in {name}: {key} names no rule this release knows")
    return run


def for_project(
    project_root: Path, config: dict[str, Any] | None = None, *, config_path: str | None = None,
    echo: Callable[[str], None] | None = _echo, walk: bool = False,
) -> PolicyRun:
    """The org policy a report path other than `aak scan` runs under: `AAK_ORG_POLICY`,
    else the config's `extends`, loaded by `load`. Nothing is downloaded (a URL is
    read from the cache) and no hash is required: those are `aak scan`'s flags.
    With `walk` (a path that reports on the whole project), the nested configs below
    the root too (`walk_tree`).

    Raises:
        PolicyError, ValueError: as `load` does; ValueError for a malformed nested config.
    """
    from agent_audit_kit.commands._common import _load_config

    loaded = _load_config(config_path, project_root) if config is None else config
    run = load(loaded, project_root, org_policy=None, config_path=config_path, allow_fetch=False,
               require_sha256=None, echo=echo)
    if walk:
        walk_tree(run, project_root, loaded, config_path=config_path)
    return run


def quiet_project(project_root: Path, config: dict[str, Any] | None = None, *, walk: bool = False) -> PolicyRun:
    """`for_project` for a path that reports but cannot stop on a policy error (the
    language server's folder diagnostics, the session summary): silent, and a
    policy that cannot be used leaves an empty run, so every finding keeps the
    rule's severity and nothing is hidden by it. A nested config that cannot be
    used leaves the policy in force and the nested configs out."""
    try:
        run = for_project(project_root, config, echo=None)
    except Exception:  # noqa: BLE001 - a broken policy or config changes nothing here (the safe direction)
        return PolicyRun()
    if walk:
        try:
            walk_tree(run, project_root, config)
        except Exception:  # noqa: BLE001 - as above: the root's settings and the policy still apply
            run.tree = None
    return run


def _root_source(project_root: Path, config_path: str | None) -> str | None:
    from agent_audit_kit.config_tree import CONFIG_NAME

    if config_path:
        return config_path
    return CONFIG_NAME if (project_root / CONFIG_NAME).is_file() else None


def _root_ignores(run: PolicyRun, config: dict[str, Any] | None, project_root: Path) -> list[str]:
    """The root config's `ignore-paths` as the floor leaves them (silently)."""
    from agent_audit_kit.commands._common import _load_config, _to_list

    loaded = _load_config(None, project_root) if config is None else config
    ignores = _to_list(merge.layered_config(loaded, run.policy).get("ignore-paths")) or []
    if run.policy is None:
        return ignores
    _rules, _excludes, kept, _clamps = merge.clamp_rules(None, None, ignores, run.policy, run.locked, {})
    return kept or []


def walk_tree(
    run: PolicyRun, project_root: Path, config: dict[str, Any] | None = None, *,
    ignore: list[str] | None = None, config_path: str | None = None,
) -> None:
    """Read every nested config below `project_root` (`config_tree.discover`), not
    entering the paths the scan ignores (`ignore`, else the config's), and attach them.

    Raises:
        ValueError: a nested config that does not parse or holds a malformed value.
    """
    from agent_audit_kit.config_tree import discover

    skipped = ignore if ignore is not None else _root_ignores(run, config, project_root)
    attach_tree(run, discover(project_root, ignore=skipped, root_source=_root_source(project_root, config_path)))


def tree_for_paths(
    run: PolicyRun, project_root: Path, paths: list[str], config: dict[str, Any] | None = None, *,
    config_path: str | None = None,
) -> None:
    """`walk_tree` for a check of `paths` (below the root): only the configs on their way.

    Raises:
        ValueError: as `walk_tree` does.
    """
    from agent_audit_kit.config_tree import for_paths

    tree = for_paths(project_root, paths, ignore=_root_ignores(run, config, project_root),
                     root_source=_root_source(project_root, config_path))
    attach_tree(run, tree)


def attach_tree(run: PolicyRun, tree: ConfigTree) -> None:
    """Keep `tree` on the run, each nested config's `exclude-rules` and `ignore-paths`
    held to the floor as the root's are (`policy.merge.clamp_rules`), and say its
    warnings and clamps."""
    if run.policy is not None and tree.scopes:
        held = []
        asked = {"exclude_rules": "repo", "ignore_paths": "repo"}
        for scope in tree.scopes:
            _rules, excludes, ignores, clamps = merge.clamp_rules(
                None, list(scope.exclude_rules) or None, list(scope.ignore_paths) or None, run.policy, run.locked,
                asked, config_name=scope.source,
            )
            _report(run, clamps)
            held.append(dataclasses.replace(scope, exclude_rules=tuple(excludes or ()),
                                            ignore_paths=tuple(ignores or ())))
        tree = tree.with_scopes(held)
    for line in tree.warnings:
        run.say(f"Warning: {line}")
    if tree.unread:
        from agent_audit_kit.config_tree import MAX_CONFIGS

        run.say(f"Warning: {tree.unread:,} nested .agent-audit-kit.yml file(s) past the first {MAX_CONFIGS:,} were "
                "not read; this scan is INCOMPLETE")
    run.tree = tree


def drop_filter(run: PolicyRun) -> Callable[[Finding], bool] | None:
    """What `run_scan(drop=...)` takes so a nested `ignore-paths` or `exclude-rules`
    drops a finding where the root's would, before the engine's stand-downs; None
    when no nested config drops anything. A locked rule is never dropped, and a
    finding that records an incomplete run is dropped only by an ignored path, as
    the root's `ignore-paths` drops it."""
    from agent_audit_kit.models import INCOMPLETE_RULE_IDS

    tree = run.tree
    if tree is None or not tree.filters:
        return None
    locked = run.locked

    def drop(finding: Finding) -> bool:
        path = finding.file_path or ""
        if tree.ignored(path):
            return True
        rule_id = finding.rule_id
        return rule_id not in INCOMPLETE_RULE_IDS and rule_id not in locked and tree.excluded(path, rule_id)

    return drop


def hidden_rules(
    run: PolicyRun, config: dict[str, Any], rules: list[str] | None = None, *, path: str | None = None,
) -> frozenset[str]:
    """The advisory-tier rules a report leaves out (`rules.tiers.config_hidden_rules`)
    under the policy's defaults and its floor's `include-advisory`; for `path`, as the
    nested config nearest above it sets `include-advisory`."""
    from agent_audit_kit.rules.tiers import config_hidden_rules

    layered = merge.layered_config(config, run.policy)
    forced = include_advisory(run, False)
    if path is not None and run.tree is not None and not forced:
        shown = run.tree.include_advisory(path, bool(layered.get("include-advisory", False)))
        layered = {**layered, "include-advisory": shown}
    return config_hidden_rules(layered, include=forced, rules=rules)


def hide(
    run: PolicyRun, result: ScanResult, config: dict[str, Any], *, include: bool = False,
    rules: list[str] | None = None,
) -> int:
    """The advisory tier on `result` (`rules.tiers.hide_for_config`), `config` being the
    root config with the policy's defaults under it: `include` (the command line's
    `--include-advisory`) or the floor shows them everywhere; else below a nested
    config the nearest one's `include-advisory` decides, and elsewhere the root's."""
    from agent_audit_kit.rules.tiers import hide_for_config

    forced = include_advisory(run, include)
    tree = run.tree
    if forced or tree is None or not tree.sets("include_advisory"):
        return hide_for_config(result, config, include=forced, rules=rules)
    default = bool(config.get("include-advisory", False))
    return hide_for_config(result, {**config, "include-advisory": False}, rules=rules,
                           shown_at=lambda path: tree.include_advisory(path, default))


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
    from agent_audit_kit.suppression import apply_project_suppressions

    result.findings.extend(refused_findings(run, project_root))
    if suppress:
        apply_project_suppressions(result, project_root, adjust=lambda settings: clamp_suppressions(run, settings))
    hide(run, result, merge.layered_config(config, run.policy), include=include, rules=rules)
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


def config_lists(
    run: PolicyRun, config: dict[str, Any],
) -> tuple[list[str] | None, list[str] | None, list[str] | None]:
    """The `rules`, `exclude-rules` and ignored paths `aak scan` runs with when no
    flag sets them, for a report path that takes none: the root config over the
    policy's defaults, merged by `aak scan`'s own merge
    (`_common._apply_config_defaults`), then held to the floor (`clamp_lists`).
    The nested configs' lists are `drop_filter`'s.

    Raises:
        ValueError: a config value `aak scan` would refuse (it exits 2 on it).
    """
    from agent_audit_kit.commands._common import _apply_config_defaults, _to_list

    merged_from: dict[str, str] = {}
    merged = _apply_config_defaults(
        merge.layered_config(config, run.policy), output_format="json", min_severity="low", fail_on=None,
        output_file=None, include_user_config=False, ignore_paths=None, rules=None, exclude_rules=None,
        verbose=False, show_score=False, owasp_report=False, compliance=None, verify_secrets=False, diff_base=None,
        llm_scan=False, sources=merged_from,
    )
    if run.policy is not None and not run.sources:
        run.sources = merge.setting_sources(config, merged_from)
    return clamp_lists(
        run, _to_list(merged["rules"]), _to_list(merged["exclude_rules"]), _to_list(merged["ignore_paths"]),
    )


def clamp_suppressions(run: PolicyRun, settings: SuppressionSettings) -> SuppressionSettings:
    """The suppression settings with the nested configs' waivers and
    `inline-suppressions` added (unless suppressions are off), then the floor's
    waiver bounds and locked rules applied to every waiver."""
    if run.tree is not None and settings.enabled and run.tree.scopes:
        settings = dataclasses.replace(
            settings, waivers=settings.waivers + run.tree.waivers, inline_scopes=run.tree.inline_scopes(),
        )
    if run.policy is None:
        return settings
    waivers, clamps = merge.clamp_waivers(settings.waivers, run.policy, run.locked, settings.today or utc_today())
    _report(run, clamps)
    return dataclasses.replace(settings, waivers=waivers, locked=run.locked)


def refused_findings(run: PolicyRun, project_root: Path) -> list[Finding]:
    """AAK-INTERNAL-SCANNER-FAIL for a policy file or a nested config the capped
    reader refused, and for nested configs past `config_tree.MAX_CONFIGS`."""
    nested = run.tree.refused if run.tree is not None else {}
    if not run.refused and not nested:
        return []
    from agent_audit_kit.config_tree import SCANNER_NAME
    from agent_audit_kit.engine import ORG_POLICY_SCANNER, _refused_file_findings

    return (_refused_file_findings(ORG_POLICY_SCANNER, run.refused, project_root)
            + _refused_file_findings(SCANNER_NAME, nested, project_root))


def apply(run: PolicyRun, result: ScanResult) -> None:
    """Severity overrides (the policy's, then the root config's with each nested
    config's laid over them below it), then the governing config, owner and
    business unit on each finding, then the policy's provenance on the result."""
    org = run.policy.severity_overrides if run.policy is not None else {}
    may_lower = run.policy is None or run.policy.floor.repo_may_lower_severity
    changed = 0
    findings = [*result.findings, *result.suppressed]
    tree = run.tree
    groups: dict[str, list[Finding]] = {"": findings}
    if tree is not None and tree.sets("severity_overrides"):
        groups = {}
        for finding in findings:
            groups.setdefault(tree.override_key(finding.file_path or ""), []).append(finding)
    notes: dict[str, None] = {}
    for group in groups.values():
        repo: Mapping[str, str] = run.repo_overrides
        if tree is not None and group:
            repo = tree.overrides(group[0].file_path or "", run.repo_overrides)
        if group and (org or repo):
            count, skipped = apply_severity_overrides(group, org, repo, repo_may_lower=may_lower)
            changed += count
            notes.update(dict.fromkeys(skipped))
    for note in notes:
        run.say(f"Note: {note}")
    if tree is not None and tree.scopes:
        tree.attribute(findings)
        result.config_scopes = [scope.directory for scope in tree.scopes]
    if run.policy is not None:
        result.policy = {
            "name": run.policy.name,
            "source": run.policy.source,
            "sha256": run.policy.sha256,
            "clamps": str(run.clamps),
            "overrides": str(changed),
        }
