"""The ``check-file`` command, and ``run_check``, which ``aak scan --stdin --as`` shares.

`aak check-file PATH` checks one file with only the scanners that read its kind
(`agent_audit_kit.fastpath`); `--stdin` checks content not yet written under
PATH's name. The exit codes are `aak scan`'s: 0 when nothing reaches `--fail-on`,
1 for findings at or above it or an incomplete check (a scanner crashed or refused
the file), 2 for an error (a missing or unreadable file, content over its cap, a
path outside `--project-root`, a malformed config).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.commands._common import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    FAIL_ON_CHOICES,
    SEVERITY_MAP,
    _fail_on,
    _load_config,
    _max_feed_age,
    _to_list,
    write_report,
)

__all__ = ["check_file_cmd", "configured_check", "reported_findings", "run_check"]

FORMATS = ("console", "json", "sarif", "compact")


def _config_list(cli_value: str | None, config: dict[str, Any], key: str) -> list[str] | None:
    return _to_list(cli_value or config.get(key))


def _file_check_object(check: Any) -> dict[str, Any]:
    return {
        "path": check.path,
        "kind": check.kind,
        "checked": check.checked,
        "reason": check.reason,
        "projectRoot": str(check.root),
        "relativePath": check.rel,
        "client": check.client,
        "scanners": list(check.scanners),
        "contextFiles": list(check.context),
        "crossFileRulesNotRun": list(check.cross_file_rules),
        "crossFileRulesFileOnly": list(check.partial_rules),
    }


def reported_findings(check: Any, min_severity: str) -> list[Any]:
    """The findings `aak check-file` prints: at or above `min_severity` (a scanner
    failure always), in the compact report's order. The editor diagnostics are these."""
    from agent_audit_kit.output.compact import sort_key

    return sorted(check.result.findings_at_or_above(SEVERITY_MAP[min_severity]), key=sort_key)


def _console(check: Any, min_severity: str) -> str:
    from agent_audit_kit.malicious_feed import stale_feed_warnings

    findings = reported_findings(check, min_severity)
    if not check.scanners:
        if check.kind == "other":
            return f"{check.path} is not a file AAK reads (kind: other); nothing was checked."
        return f"{check.path} ({check.kind}): nothing was checked: {check.reason}."
    label = check.kind if not check.client else f"{check.kind}, {check.client}"
    head = f"{check.path} ({label}, {len(check.scanners)} scanners, root {check.root})"
    lines = [head]
    if not check.checked:
        lines.append(f"  Not judged as {check.kind}: {check.reason}. Any finding below is from a rule that reads every file.")
    elif check.reason:
        lines.append(f"  Not read yet: {check.reason}.")
    for f in findings:
        location = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
        lines.append(f"  {f.rule_id} [{f.severity.value.upper()}] {f.title} -> {location}")
    hidden = len(check.result.findings) - len(findings)
    summary = f"{len(findings)} finding(s)" + (f", {hidden} below {min_severity} not shown" if hidden else "")
    if check.result.suppressed:
        summary += f", {len(check.result.suppressed)} suppressed"
    lines.append(summary + ".")
    if check.result.advisory_hidden:
        from agent_audit_kit.output.notices import advisory_hidden_line

        lines.append(advisory_hidden_line(check.result.advisory_hidden) + ".")
    if check.cross_file_rules:
        lines.append(
            f"Not run, they compare files a one-file check does not copy: {', '.join(check.cross_file_rules)} "
            "(`aak scan` runs them)."
        )
    if check.partial_rules:
        lines.append(
            f"Run on this file alone, so a finding that needs another file is missed: "
            f"{', '.join(check.partial_rules)}."
        )
    lines.extend(stale_feed_warnings(check.result.data_feeds))
    return "\n".join(lines)


def _render(check: Any, output_format: str, min_severity: str, max_findings: int) -> str:
    from agent_audit_kit.output import compact, json_report, sarif

    severity = SEVERITY_MAP[min_severity]
    root = check.root
    if output_format == "json":
        return json_report.format_results(
            check.result, severity, project_root=root, line_cache=check.line_cache,
            file_check=_file_check_object(check),
        )
    if output_format == "sarif":
        return sarif.format_results(check.result, severity, project_root=root, line_cache=check.line_cache)
    if output_format == "compact":
        return compact.format_results(
            check.result, severity, max_findings=max_findings, extra={"fileCheck": _file_check_object(check)},
        )
    return _console(check, min_severity)


def _exit_code(check: Any, fail_on: str) -> int:
    """`aak scan`'s order: INCOMPLETE (1), then `--fail-on` (1, NOT_GATING rules skipped)."""
    from agent_audit_kit.rules.gating import gates_build

    if check.result.incomplete:
        click.echo("INCOMPLETE: a scanner did not finish the file (a crash or a refused file):", err=True)
        for f in check.result.scanner_failures:
            click.echo(f"  {f.evidence}", err=True)
        return EXIT_FINDINGS
    if fail_on == "none":
        return 0
    threshold = SEVERITY_MAP[fail_on]
    exceeding = [f for f in check.result.findings if f.severity >= threshold and gates_build(f.rule_id)]
    if exceeding:
        click.echo(f"FAILED: {len(exceeding)} finding(s) at or above --fail-on {fail_on}.", err=True)
        return EXIT_FINDINGS
    return 0


def configured_check(
    path: Path,
    *,
    content: bytes | None = None,
    project_root: Path | None = None,
    min_severity: str = "low",
    fail_on: str | None = None,
    config_path: str | None = None,
    rules: str | None = None,
    exclude_rules: str | None = None,
    ignore_paths: str | None = None,
    max_feed_age: int | None = None,
    all_scanners: bool = False,
    no_suppressions: bool = False,
    inline_suppressions: bool = True,
    include_advisory: bool = False,
    keep_advisory: bool = False,
) -> tuple[Any, str, str]:
    """`fastpath.check_file` with the project's config, as `aak check-file` runs it.

    The one path from a file to its findings that `aak check-file`, `aak scan
    --stdin --as`, the language server, the MCP server's `aak_check_config` and
    the config gate share, so an editor shows what the command prints.

    `inline_suppressions=False` keeps the waivers and baseline but not `aak-ignore`
    comments in the checked content (the MCP server's `aak_check_config`, R36).

    The advisory tier (`rules/tiers.py`) is applied as `aak scan` applies it: the
    findings of advisory-tier rules are counted in `result.advisory_hidden` and
    dropped, unless `include_advisory`, the config's `include-advisory` or a rule
    list naming them asks for them. `keep_advisory` skips the tier for a caller
    that decides on every finding and applies it to what it shows (the gate).

    The org policy (`AAK_ORG_POLICY`, else the config's `extends`;
    `commands._policy_scan`) applies as `aak scan` applies it: its defaults under
    the config, its floor on the severity, the threshold, the feed age, the rule
    and path lists and the suppressions, its allow and deny lists through the
    `org_policy` scanner, then the severity overrides (the policy's, then the
    config's `severity-overrides`), so a finding has one severity in every
    surface, and the gate decides on it. Nothing is printed: its notes are for
    `aak scan`. A policy that cannot be used raises, as a malformed config does.

    The nested `.agent-audit-kit.yml` files on the way down to the file
    (`config_tree.for_paths`) apply as `aak scan` of the root applies them: their
    `ignore-paths` and `exclude-rules`, waivers, `inline-suppressions`,
    `include-advisory` and `severity-overrides`, under the same floor. A
    malformed one raises.

    Returns:
        `(check, min_severity, fail_on)`: the `FileCheck`, the severity floor (the
        option, else the config's `severity`) and the `--fail-on` threshold.

    Raises:
        Exception: A malformed config, an unreadable or over-cap file, or content
            over its cap; `aak check-file` exits 2 on any of them.
    """
    from agent_audit_kit import fastpath
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.policy.merge import layered_config

    root = project_root or fastpath.find_project_root(path)
    config = _load_config(config_path, root)
    policy_run = _policy_scan.for_project(root, config, config_path=config_path, echo=None)
    rel = _below(path, root)
    if rel is not None:
        _policy_scan.tree_for_paths(policy_run, root, [rel], config, config_path=config_path)
    layered = layered_config(config, policy_run.policy)
    if min_severity == "low":
        min_severity = str(layered.get("severity", min_severity))
    if min_severity not in SEVERITY_MAP:
        raise ValueError(f"severity in the config must be one of {', '.join(SEVERITY_MAP)} (got {min_severity!r})")
    held = _policy_floor(policy_run, min_severity, _fail_on(fail_on, layered), _max_feed_age(max_feed_age, layered))
    min_severity, threshold, feed_age = held
    rule_list, excludes, ignores = _policy_scan.clamp_lists(
        policy_run, _config_list(rules, layered, "rules"), _config_list(exclude_rules, layered, "exclude-rules"),
        _config_list(ignore_paths, layered, "ignore-paths"),
    )
    if rel is not None and policy_run.tree is not None and policy_run.tree.ignored(rel):
        ignores = [*(ignores or []), rel]  # a nested config's ignore-paths covers it
    check = fastpath.check_file(
        path,
        content=content,
        project_root=project_root,
        rules=rule_list,
        exclude_rules=excludes,
        ignore_paths=ignores,
        max_feed_age_days=feed_age,
        all_scanners=all_scanners,
        suppressions=not no_suppressions,
        inline_suppressions=inline_suppressions,
        org_policy=policy_run.policy,
        adjust_suppressions=lambda settings: _policy_scan.clamp_suppressions(policy_run, settings),
        drop=_policy_scan.drop_filter(policy_run),
    )
    check.result.findings.extend(_policy_scan.refused_findings(policy_run, root))
    if not keep_advisory:
        _policy_scan.hide(policy_run, check.result, layered, include=include_advisory, rules=rule_list)
    _policy_scan.apply(policy_run, check.result)
    return check, min_severity, threshold


def _below(path: Path, root: Path) -> str | None:
    """`path` below `root` in POSIX form, None when it is not below it."""
    import os

    try:
        rel = Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(root)))
    except ValueError:
        return None
    return rel.as_posix() if rel.parts else None


def _policy_floor(run: Any, min_severity: str, threshold: str, feed_age: int) -> tuple[str, str, int]:
    """The severity floor, the threshold and the feed age as the org policy's floor
    leaves them (`policy.merge.clamp_settings`, silently)."""
    if run.policy is None:
        return min_severity, threshold, feed_age
    from agent_audit_kit.policy.merge import clamp_settings

    merged: dict[str, Any] = {
        "min_severity": min_severity, "fail_on": threshold, "max_feed_age": feed_age,
        "fail_on_stale_feed": False, "include_advisory": False, "fail_on_default": False,
    }
    clamp_settings(merged, {}, run.policy, allow_scanner_failure=False)
    return str(merged["min_severity"]), str(merged["fail_on"]), int(merged["max_feed_age"])


def run_check(
    path: Path,
    *,
    content: bytes | None = None,
    project_root: Path | None = None,
    output_format: str = "console",
    min_severity: str = "low",
    fail_on: str | None = None,
    config_path: str | None = None,
    rules: str | None = None,
    exclude_rules: str | None = None,
    ignore_paths: str | None = None,
    max_findings: int = 25,
    max_feed_age: int | None = None,
    all_scanners: bool = False,
    no_suppressions: bool = False,
    output_file: str | None = None,
    include_advisory: bool = False,
) -> None:
    """Check one file, print the report, and exit with `aak scan`'s codes.

    The `.agent-audit-kit.yml` at the project root (or `config_path`) supplies
    `rules`, `exclude-rules`, `ignore-paths`, `severity`, `fail-on`,
    `max-feed-age` and `include-advisory` where the command line does not.
    """
    try:
        check, min_severity, threshold = configured_check(
            path, content=content, project_root=project_root, min_severity=min_severity, fail_on=fail_on,
            config_path=config_path, rules=rules, exclude_rules=exclude_rules, ignore_paths=ignore_paths,
            max_feed_age=max_feed_age, all_scanners=all_scanners, no_suppressions=no_suppressions,
            include_advisory=include_advisory,
        )
    except Exception as exc:  # noqa: BLE001 — a malformed config or an unreadable file exits 2, as for `aak scan`
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    output = _render(check, output_format, min_severity, max_findings)
    if output_file:
        write_report(output_file, output + "\n", check.root)
    else:
        click.echo(output)
    code = _exit_code(check, threshold)
    if code:
        sys.exit(code)


@click.command("check-file")
@click.argument("path", type=click.Path(dir_okay=False))
@click.option(
    "--stdin", "from_stdin", is_flag=True, default=False,
    help="Check the content on stdin, as the file PATH would hold it; PATH need not exist.",
)
@click.option(
    "--project-root", type=click.Path(exists=True, file_okay=False), default=None,
    help="The project root to judge PATH under. Default: the nearest directory above it holding "
         ".agent-audit-kit.yml, else .git, else the one above a client path such as .claude/.",
)
@click.option("--format", "output_format", type=click.Choice(FORMATS), default="console", help="Output format.")
@click.option(
    "--severity", "min_severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="low",
    help="Minimum severity to report.",
)
@click.option(
    "--fail-on", type=click.Choice(FAIL_ON_CHOICES), default=None,
    help="Exit 1 if any finding is at or above this severity. Default: the config's fail-on, else critical, "
         "as for aak scan.",
)
@click.option("--config", "config_path", type=click.Path(), default=None, help="Path to .agent-audit-kit.yml.")
@click.option("--rules", default=None, help="Comma-separated rule IDs to run (default: all).")
@click.option("--exclude-rules", default=None, help="Comma-separated rule IDs to skip.")
@click.option(
    "--max-findings", type=click.IntRange(1, 200), default=25,
    help="With --format compact, the most findings listed (the rest are counted).",
)
@click.option(
    "--max-feed-age", type=click.IntRange(min=0), default=None, metavar="DAYS",
    help="Call the malicious-release and advisory feeds stale past DAYS days, as aak scan does.",
)
@click.option(
    "--all-scanners", is_flag=True, default=False,
    help="Run every scanner on the one-file root, not only those that read its kind (to debug the selection).",
)
@click.option(
    "--no-suppressions", is_flag=True, default=False,
    help="Ignore aak-ignore comments, waivers and the baseline.",
)
@click.option(
    "--include-advisory", is_flag=True, default=False,
    help="Also list the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory "
         "does; the config's include-advisory does the same.",
)
def check_file_cmd(
    path: str,
    from_stdin: bool,
    project_root: str | None,
    output_format: str,
    min_severity: str,
    fail_on: str | None,
    config_path: str | None,
    rules: str | None,
    exclude_rules: str | None,
    max_findings: int,
    max_feed_age: int | None,
    all_scanners: bool,
    no_suppressions: bool,
    include_advisory: bool,
) -> None:
    """Check one agent file, or content not yet written, in a fraction of a scan's time."""
    from agent_audit_kit.fastpath import CONTENT_MAX_BYTES

    content = sys.stdin.buffer.read(CONTENT_MAX_BYTES + 1) if from_stdin else None
    run_check(
        Path(path),
        content=content,
        project_root=Path(project_root) if project_root else None,
        output_format=output_format,
        min_severity=min_severity,
        fail_on=fail_on,
        config_path=config_path,
        rules=rules,
        exclude_rules=exclude_rules,
        max_findings=max_findings,
        max_feed_age=max_feed_age,
        all_scanners=all_scanners,
        no_suppressions=no_suppressions,
        include_advisory=include_advisory,
    )
