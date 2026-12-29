from __future__ import annotations

import sys
import warnings
from pathlib import Path

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands import _policy_scan
from agent_audit_kit.commands._common import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_PASS,
    FAIL_ON_CHOICES,
    SEVERITY_MAP,
    _apply_config_defaults,
    _load_config,
    _project_policy,
    _project_scan_args,
    _project_suppressions,
    _to_list,
    write_report,
)
from agent_audit_kit.commands._help import START_HERE, SectionedGroup
from agent_audit_kit.commands.bitbucket_insights import bitbucket_insights_cmd
from agent_audit_kit.models import Severity
from agent_audit_kit.commands.check_file import check_file_cmd
from agent_audit_kit.commands.discover import discover_cmd
from agent_audit_kit.commands.evidence import evidence_cmd
from agent_audit_kit.commands.fix import fix_cmd
from agent_audit_kit.commands.hook import hook_cmd
from agent_audit_kit.commands._live_options import live_options, live_settings
from agent_audit_kit.commands.inspect_ide import inspect_ide_cmd
from agent_audit_kit.commands.install_precommit import install_precommit_cmd
from agent_audit_kit.commands.integrate import integrate_cmd
from agent_audit_kit.commands.inventory import inventory_cmd
from agent_audit_kit.commands.mcp import mcp_cmd
from agent_audit_kit.commands.policy import policy_group
from agent_audit_kit.commands.proxy import kill_cmd, proxy_cmd
from agent_audit_kit.commands.rule import rule_cmd
from agent_audit_kit.commands.sbom import sbom_cmd
from agent_audit_kit.commands.scan import scan_cmd
from agent_audit_kit.commands.update import update_cmd
from agent_audit_kit.commands.vet import vet_cmd
from agent_audit_kit.engine import run_scan
from agent_audit_kit.output.frameworks import REPORT_CHOICES
from agent_audit_kit.output.notices import advisory_hidden_line

# Re-exported so `from agent_audit_kit.cli import SEVERITY_MAP` (and the rest)
# keeps resolving after the #701 split. Listed explicitly rather than left to
# an implicit star-import so ruff does not read them as unused.
__all__ = [
    "cli",
    "main",
    "scan_cmd",
    "install_precommit_cmd",
    "update_cmd",
    "SEVERITY_MAP",
    "FAIL_ON_CHOICES",
    "EXIT_PASS",
    "EXIT_FINDINGS",
    "EXIT_ERROR",
    "_to_list",
    "_load_config",
    "_apply_config_defaults",
]


@click.group(cls=SectionedGroup, invoke_without_command=True, epilog=START_HERE)
@click.pass_context
@click.version_option(version=__version__)
@click.option(
    "--emit-coverage",
    is_flag=True,
    default=False,
    help="Emit the per-rule framework coverage crosswalk (id, severity, CVEs, "
         "OWASP MCP, OWASP Agentic, NSA MCP CSI, EU AI Act) and exit.",
)
@click.option(
    "--format",
    "coverage_format",
    type=click.Choice(["json", "md"]),
    default="md",
    help="Output format for --emit-coverage (default: md).",
)
def cli(ctx: click.Context, emit_coverage: bool, coverage_format: str) -> None:
    """AgentAuditKit -- Security scanner for MCP-connected AI agent pipelines."""
    if emit_coverage:
        from agent_audit_kit.output.coverage_map import render_json, render_markdown

        click.echo((render_json() if coverage_format == "json" else render_markdown()), nl=False)
        ctx.exit(0)
    if ctx.invoked_subcommand is None:
        ctx.invoke(scan_cmd)


# Registered rather than decorated: these commands live in
# agent_audit_kit/commands/, and a `@cli.command` there would need to import
# this module, which imports them. See issue #701.
cli.add_command(scan_cmd)
cli.add_command(check_file_cmd)
cli.add_command(discover_cmd)
cli.add_command(inspect_ide_cmd)
cli.add_command(install_precommit_cmd)
cli.add_command(update_cmd)
cli.add_command(sbom_cmd)
cli.add_command(proxy_cmd)
cli.add_command(kill_cmd)
cli.add_command(rule_cmd)
cli.add_command(fix_cmd)
cli.add_command(mcp_cmd)
cli.add_command(vet_cmd)
cli.add_command(hook_cmd)
cli.add_command(integrate_cmd)
cli.add_command(bitbucket_insights_cmd)
cli.add_command(evidence_cmd)
cli.add_command(policy_group)
cli.add_command(inventory_cmd)


@cli.command("pin")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@live_options
def pin_cmd(path: str, **live: object) -> None:
    """Pin current MCP tool definitions and server launches for rug pull detection.

    With --live, also pin what each configured server lists at run time (after
    per-server consent for a stdio server), as `live:<server>/<tool>` entries.
    Exits 2 when the pin file cannot be written inside the project, for
    instance because `.agent-audit-kit` is a link that leads out of it.
    """
    from agent_audit_kit.fix import _PartlyWritten
    from agent_audit_kit.pinning import PIN_FILE, PinWriteError, write_pins

    project_root = Path(path)
    settings = live_settings(**live)  # type: ignore[arg-type]
    live_tools = None
    if settings is not None:
        from agent_audit_kit.live.pins import pin_tools

        live_tools = pin_tools(project_root, settings, lambda line: click.echo(line, err=True))
    try:
        counts = write_pins(project_root, live_tools=live_tools)
    except PinWriteError as exc:
        # A write that failed part way says so itself; anything else wrote nothing.
        tail = "" if isinstance(exc.args[0], _PartlyWritten) else f" {PIN_FILE} was not written."
        click.echo(f"Cannot pin: {exc}.{tail}", err=True)
        sys.exit(EXIT_ERROR)
    click.echo(f"Pinned {counts.tools} tool definition(s) to .agent-audit-kit/tool-pins.json")
    click.echo(f"Pinned {counts.servers} server launch(es) in the same file")
    if live_tools is not None:
        click.echo(f"Pinned {sum(map(len, live_tools.values()))} live tool definition(s) from "
                   f"{len(live_tools)} server(s) in the same file")


@cli.command("verify")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@live_options
def verify_cmd(path: str, **live: object) -> None:
    """Verify MCP tool definitions and server launches against pinned hashes.

    Exits 1 when a tool or server changed, was added or was removed, 2 when the
    pin file cannot be read or the check fails, and 0 when everything matches
    its pin. A pin file written before v2 is compared as it was written, and a
    note on stderr says to pin again; the exit code is the comparison's. With
    --live, the servers are listed again and the live pins compared too; when
    nothing changed but a server with live pins was not listed, it exits 2.
    """
    from agent_audit_kit.pinning import PIN_V1_NOTE, PinFileError, live_note, predates_v2, verify_pins

    project_root = Path(path)
    settings = live_settings(**live)  # type: ignore[arg-type]
    not_compared: list[str] = []
    try:
        findings = verify_pins(project_root)
        if settings is not None:
            from agent_audit_kit.live.pins import compare

            compared = compare(project_root, settings, lambda line: click.echo(line, err=True))
            findings += compared.findings
            not_compared = compared.not_compared
    except PinFileError as exc:
        # This printed "All tool definitions match their pins." and exited 0:
        # nothing had been compared, because the pin file did not parse.
        click.echo(f"Cannot verify: {exc}. No tool definition was compared with its pin.", err=True)
        sys.exit(EXIT_ERROR)
    except Exception as exc:  # noqa: BLE001
        # A check that failed for another reason, such as an MCP config it
        # could not decode, ended in a traceback and exit 1, the code for
        # drift, while `watch --once` reported the same failure and exited 2.
        click.echo(
            f"Cannot verify: the check raised {type(exc).__name__}: {exc}. "
            "No tool definition was compared with its pin.",
            err=True,
        )
        sys.exit(EXIT_ERROR)
    if predates_v2(project_root):
        click.echo(PIN_V1_NOTE, err=True)
    if settings is None and live_note(project_root):
        click.echo(live_note(project_root), err=True)
    if not_compared:
        click.echo(f"Not compared: the live pins of {', '.join(not_compared)}, which were not listed this "
                   "time (see the lines above); exiting 2.", err=True)
    if not findings and not not_compared:
        click.echo("All tool definitions match their pins.")
    elif not findings:
        sys.exit(EXIT_ERROR)
    else:
        click.echo(f"{len(findings)} tool definition change(s) detected:")
        for f in findings:
            click.echo(f"  {f.severity.value.upper()}: {f.title} -- {f.evidence}")
        # This exited 0 after listing the changes, so the "in CI, verify nothing
        # changed" step in docs/cli.md could never fail a job.
        sys.exit(EXIT_FINDINGS)


@cli.command("score")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=True, dir_okay=True, resolve_path=True))
@click.option("--badge", is_flag=True, default=False, help="Generate SVG badge (project-score mode only).")
@click.option(
    "--badge-json", is_flag=True, default=False,
    help="Write a shields.io endpoint badge to the -o file and NAME-provenance.json beside it "
         "(release, rule-bundle SHA-256, commit, date, counts; project-score mode only).",
)
@click.option("--aivss", is_flag=True, default=False, help="Annotate a SARIF file with AIVSS v0.8 scores.")
@click.option("--output", "-o", "output_file", type=click.Path(), default=None)
@click.option(
    "--include-advisory", is_flag=True, default=False,
    help="Also count the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory "
         "does; the config's include-advisory does the same.",
)
def score_cmd(
    path: str, badge: bool, badge_json: bool, aivss: bool, output_file: str | None, include_advisory: bool,
) -> None:
    """Score a project (legacy AAK letter grade) OR annotate a SARIF
    file with AIVSS v0.8 scores via --aivss."""
    import json

    from agent_audit_kit.scoring import compute_score, generate_badge

    target = Path(path)
    if badge_json and (badge or aivss or not output_file):
        click.echo("score: --badge-json takes -o PATH (such as .aak/badge.json) and neither "
                   "--badge nor --aivss.", err=True)
        sys.exit(EXIT_ERROR)

    # SARIF mode: --aivss + a file path → annotate SARIF.
    if aivss:
        if target.is_dir():
            click.echo("--aivss expects a SARIF file path, not a directory.", err=True)
            sys.exit(EXIT_ERROR)
        from agent_audit_kit.rules.builtin import get_rule
        from agent_audit_kit.scoring.aivss import annotate_sarif

        sarif = json.loads(target.read_text(encoding="utf-8"))
        annotated = annotate_sarif(sarif, get_rule)
        text = json.dumps(annotated, indent=2)
        if output_file:
            write_report(output_file, text, target)
            click.echo(f"wrote {output_file}", err=True)
        else:
            click.echo(text)
        return

    # Legacy project-score mode.
    if target.is_file():
        click.echo(
            "score: pass a project directory, or pass a SARIF file with --aivss.",
            err=True,
        )
        sys.exit(EXIT_ERROR)
    policy_run = _project_policy(target)
    result = run_scan(project_root=target, **_project_scan_args(target, policy_run))
    _project_suppressions(result, target, include_advisory=include_advisory, policy_run=policy_run)
    compute_score(result)
    grade = result.grade or "F"
    # Closes #14: ANSI-color the grade per band.
    grade_color = {
        "A": "green",
        "B": "green",
        "C": "yellow",
        "D": "red",
        "F": "red",
    }.get(grade.upper(), "white")
    score_text = click.style(f"{result.score}/100", bold=True)
    grade_text = click.style(grade, fg=grade_color, bold=True)
    click.echo(f"\nSecurity Score: {score_text}  Grade: {grade_text}\n")
    if result.advisory_hidden:
        click.echo(f"{advisory_hidden_line(result.advisory_hidden)}\n")
    # A grade computed from a run whose scanners crashed is an upper bound, not
    # a measurement: the findings those scanners would have produced are simply
    # absent from the penalty sum. Reporting the number without the caveat is
    # the half of issue #743 that does the damage.
    failures = result.scanner_failures
    if failures:
        click.echo(
            click.style(
                f"WARNING: {len(result.failed_scanners)} scanner(s) did not finish every "
                "file during this scan (a crash, a refused file or the time budget), so this grade is an "
                "upper bound, not a measurement.",
                fg="red",
                bold=True,
            ),
            err=True,
        )
        for f in failures:
            click.echo(f"  {f.evidence}", err=True)
        sys.exit(EXIT_FINDINGS)
    if badge_json and output_file:
        from agent_audit_kit.scoring.badge_json import write_badge_files

        try:
            written = write_badge_files(result, target, Path(output_file))
        except OSError as exc:
            click.echo(f"score: cannot write the badge: {exc}", err=True)
            sys.exit(EXIT_ERROR)
        click.echo(f"Badge written to {written[0]}")
        click.echo(f"Provenance written to {written[1]}")
    if badge:
        svg = generate_badge(result.score or 0, result.grade or "F")
        if output_file:
            write_report(output_file, svg, target)
            click.echo(f"Badge written to {output_file}")
        else:
            click.echo(svg)


@cli.group("corpus")
def corpus_cmd() -> None:
    """Refresh threat-corpus data files (IPI payloads, FHI suffixes, ...)."""


@corpus_cmd.command("update")
@click.option("--ipi", "update_ipi", is_flag=True, default=False, help="Update the wild IPI payload corpus.")
@click.option("--fhi", "update_fhi", is_flag=True, default=False, help="Update the FHI universal-suffix corpus.")
@click.option("--all", "update_all", is_flag=True, default=False, help="Update every corpus listed in the manifest.")
@click.option("--manifest", "manifest_url", default=None, help="Override the manifest URL (default: public/corpora/manifest.json on main).")
def corpus_update_cmd(
    update_ipi: bool, update_fhi: bool, update_all: bool, manifest_url: str | None
) -> None:
    """Pull the corpus manifest and refresh local data files (SHA-256 pinned)."""
    from agent_audit_kit.corpus.manifest import (
        CorpusVerificationError,
        fetch_and_verify,
        load_manifest,
        write_corpus,
    )

    if not (update_ipi or update_fhi or update_all):
        click.echo("Error: pass at least one of --ipi / --fhi / --all", err=True)
        sys.exit(EXIT_ERROR)

    selected_ids: set[str] = set()
    if update_all:
        selected_ids = {"ipi_wild_2026_04", "fhi_universal_suffixes"}
    if update_ipi:
        selected_ids.add("ipi_wild_2026_04")
    if update_fhi:
        selected_ids.add("fhi_universal_suffixes")

    try:
        # An entry the loader skips (a target_filename that is not a bare file name)
        # is a warning, said here in the command's own voice rather than through
        # Python's warning printer.
        with warnings.catch_warnings(record=True) as skipped:
            warnings.simplefilter("always")
            entries = load_manifest(manifest_url)
    except Exception as exc:  # noqa: BLE001
        click.echo(f"Error: failed to load manifest: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    for warning in skipped:
        click.echo(f"Warning: {warning.message}", err=True)

    failures = 0
    for entry in entries:
        if entry.id not in selected_ids:
            continue
        try:
            body = fetch_and_verify(entry)
        except CorpusVerificationError as exc:
            click.echo(f"  {entry.id}: VERIFY FAILED — {exc}", err=True)
            failures += 1
            continue
        except Exception as exc:  # noqa: BLE001
            click.echo(f"  {entry.id}: fetch failed — {exc}", err=True)
            failures += 1
            continue
        write_corpus(entry, body)
        click.echo(f"  {entry.id}: refreshed -> {entry.target_path}")
    if failures:
        sys.exit(EXIT_ERROR)


@cli.command("diff")
@click.version_option(version=__version__)
@click.option(
    "--baseline", "baseline_path",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
    help="Path to the prior SARIF file to diff against.",
)
@click.option(
    "--current", "current_path",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
    help="Path to the current SARIF file.",
)
@click.option(
    "--output", "-o", "output_path",
    type=click.Path(),
    default=None,
    help="Write the diff SARIF here. Default: stdout.",
)
@click.option(
    "--fail-on-new",
    is_flag=True,
    default=False,
    help=(
        "Exit 1 if any results are tagged `newly_introduced`. Results from rules "
        "that do not gate builds yet (instruction-file rules) are reported, not counted. "
        "Under an org policy (AAK_ORG_POLICY) whose floor sets fail-on, a new result at or "
        "above it exits 1 without this flag."
    ),
)
def diff_cmd(
    baseline_path: str, current_path: str, output_path: str | None, fail_on_new: bool
) -> None:
    """Diff two SARIF files: tag every result with newly_introduced /
    newly_resolved / still_present."""
    from agent_audit_kit.sarif.diff import diff_sarif, dump_sarif, load_sarif

    baseline = load_sarif(Path(baseline_path).read_text(encoding="utf-8"))
    current = load_sarif(Path(current_path).read_text(encoding="utf-8"))
    out = diff_sarif(baseline, current)
    body = dump_sarif(out)
    if output_path:
        write_report(output_path, body, None)
    else:
        click.echo(body)

    summary = (
        out.get("runs", [{}])[0]
        .get("properties", {})
        .get("aak_diff_summary", {})
    )
    click.echo(
        f"diff: {summary.get('newly_introduced', 0)} new, "
        f"{summary.get('newly_resolved', 0)} resolved, "
        f"{summary.get('still_present', 0)} still present.",
        err=True,
    )
    # The org policy's floor (`AAK_ORG_POLICY`): with a `fail-on`, a new result at or
    # above it fails the diff even when the CI file leaves --fail-on-new out.
    threshold = _diff_threshold(fail_on_new)
    if threshold is not None:
        # The same gate as `scan --fail-on`: rules in rules.gating.NOT_GATING
        # report but do not fail a build until their precision is published.
        from agent_audit_kit.rules.gating import gates_build, reasons

        new = [
            r for r in out.get("runs", [{}])[0].get("results", [])
            if (r.get("properties") or {}).get("aak_diff_state") == "newly_introduced"
            and _result_severity(r) >= SEVERITY_MAP[threshold]
        ]
        held = [r for r in new if not gates_build(r.get("ruleId", ""))]
        if held:
            click.echo(
                f"diff: {len(held)} new result(s) from {reasons({r.get('ruleId', '') for r in held})} "
                "are reported, not gating.",
                err=True,
            )
        if len(new) > len(held):
            sys.exit(EXIT_FINDINGS)


def _diff_threshold(fail_on_new: bool) -> str | None:
    """`_policy_scan.diff_threshold` under `AAK_ORG_POLICY` (a diff reads no project
    config); a policy that cannot be used exits 2, as for `aak scan`."""
    try:
        return _policy_scan.diff_threshold(_policy_scan.for_project(Path.cwd(), {}), fail_on_new)
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)


def _result_severity(result: dict) -> Severity:
    """A SARIF result's severity, from the `security-severity` AAK writes (which
    follows a severity override); an unscored result counts as critical."""
    from agent_audit_kit.output.sarif import SEVERITY_TO_SCORE

    score = str((result.get("properties") or {}).get("security-severity", ""))
    return next((sev for sev, value in SEVERITY_TO_SCORE.items() if value == score), Severity.CRITICAL)


@cli.command("suggest")
@click.version_option(version=__version__)
@click.argument("sarif_path", type=click.Path(exists=True, file_okay=True, dir_okay=False))
@click.option(
    "--pr", "pr_mode", is_flag=True, default=False,
    help="Emit a Markdown PR body suitable for `gh pr create --body-file -`.",
)
@click.option(
    "--apply-trivial", is_flag=True, default=False,
    help="Apply the mechanically-safe fixes in-place, for rules marked auto-fixable (safe fixes only "
         "unless --unsafe-fixes). Writes a log to .agent-audit-kit/fix-log.json. Same engine as "
         "`agent-audit-kit fix`.",
)
@click.option(
    "--project", "project_path", default=".",
    type=click.Path(exists=True, file_okay=False, resolve_path=True),
    help="Project root to apply fixes to with --apply-trivial (default: current directory). "
         "The SARIF argument says what was found; this says where to fix it.",
)
@click.option(
    "--dry-run", is_flag=True, default=False,
    help="With --apply-trivial or --auto-pr, report what would change without writing.",
)
@click.option(
    "--auto-pr", "auto_pr", is_flag=True, default=False,
    help="Apply allow-listed mechanical fixes on a new branch and open a DRAFT PR "
         "via the `gh` CLI. Off by default. Refuses if any pending fix is for a "
         "rule outside the auto-PR allow-list, or if the working tree is dirty. "
         "AAK never handles a token: delivery runs under your own `gh auth`.",
)
@click.option(
    "--unsafe-fixes", is_flag=True, default=False,
    help="With --apply-trivial or --auto-pr, also apply fixes that can change what runs.",
)
@click.option(
    "--output", "-o", "output_path",
    type=click.Path(),
    default=None,
    help="Write the Markdown body here. Default: stdout.",
)
def suggest_cmd(
    sarif_path: str, pr_mode: bool, apply_trivial: bool, project_path: str,
    dry_run: bool, auto_pr: bool, unsafe_fixes: bool, output_path: str | None
) -> None:
    """Generate per-finding remediation hints from a SARIF run."""
    from agent_audit_kit.remediation.engine import sarif_to_markdown

    sarif_text = Path(sarif_path).read_text(encoding="utf-8")
    body = sarif_to_markdown(sarif_text, pr_mode=pr_mode)
    if output_path:
        write_report(output_path, body, None)
    else:
        click.echo(body)

    if auto_pr:
        from agent_audit_kit.autopr import AutoPrError, open_auto_pr, plan_auto_pr

        try:
            plan = plan_auto_pr(Path(project_path), unsafe_fixes=unsafe_fixes)
        except AutoPrError as exc:
            click.echo(f"suggest --auto-pr: {exc}", err=True)
            sys.exit(EXIT_ERROR)
        for fix in plan.fixes:
            click.echo(f"  + {fix.rule_id}  {fix.file_path}", err=True)
        for fix in plan.unchanged:
            click.echo(f"  = {fix.rule_id}  {fix.file_path}  (changes nothing: {fix.description})", err=True)
        for fix in plan.blocked:
            click.echo(f"  - {fix.rule_id}  {fix.file_path}  ({plan.blocked_reason(fix)})", err=True)
        if dry_run:
            verdict = "would open" if plan.is_runnable else "would refuse"
            click.echo(
                f"suggest: {verdict} a draft PR on branch '{plan.branch or '-'}' "
                f"with {len(plan.fixes)} fix(es).",
                err=True,
            )
            return
        try:
            url = open_auto_pr(Path(project_path), plan)
        except AutoPrError as exc:
            click.echo(f"suggest --auto-pr: {exc}", err=True)
            sys.exit(EXIT_ERROR)
        click.echo(f"suggest: opened draft PR {url}", err=True)
        return

    if not apply_trivial:
        return

    # Delegates to the same engine as `agent-audit-kit fix`. The flag shipped in
    # v0.3.8 printing "not yet implemented (queued for v0.3.9)" and was still
    # printing it seventy releases later, while `fix` did exactly this the whole
    # time — so the work was to wire the two together, not to write a fixer.
    from agent_audit_kit.fix import run_fixes

    fixes = run_fixes(Path(project_path), dry_run=dry_run, unsafe_fixes=unsafe_fixes)
    if not fixes:
        click.echo(
            "suggest: no mechanically-safe fix applies here. Only rules marked "
            "auto-fixable are applied, and only their safe fixes without --unsafe-fixes; "
            "everything else in the body above needs a human.",
            err=True,
        )
        return

    verb = "would apply" if dry_run else "applied"
    click.echo(f"suggest: {verb} {len(fixes)} fix(es):", err=True)
    for fix in fixes:
        click.echo(f"  {fix.rule_id}  {fix.file_path}", err=True)
    if not dry_run:
        # This also said "log written to .agent-audit-kit/fix-log.json". `run_fixes`
        # now refuses a log that would land outside the project, and says so on
        # stderr, so the claim would contradict that line.
        click.echo(
            "suggest: review the diff before committing — these are mechanical "
            "edits, not reviewed changes.",
            err=True,
        )


@cli.command("watch")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option("--interval", "interval_seconds", type=int, default=300,
              help="Seconds between checks (default 300 = 5 minutes).")
@click.option("--webhook", "webhook_url", default=None,
              help="HTTP endpoint to POST a Slack-shaped JSON when drift is detected. "
                   "Falls back to $AAK_WEBHOOK_URL.")
@click.option("--once", is_flag=True, default=False,
              help="Run a single check and exit (useful for cron/CI): 1 on drift, "
                   "2 when the pin file is unreadable or the check failed, 0 otherwise.")
def watch_cmd(path: str, interval_seconds: int, webhook_url: str | None, once: bool) -> None:
    """Continuously monitor pinned tool surface for drift (Ctrl-C to stop).

    With `--once`, exits as `verify` does: 1 when a tool changed, was added or
    was removed, 2 when the pin file cannot be read or the check fails, and 0
    otherwise. Without it, a drift is reported and the watch goes on; it exits
    0 when stopped.
    """
    from agent_audit_kit.watch import run_watch

    result = run_watch(
        Path(path),
        interval_seconds=interval_seconds,
        webhook_url=webhook_url,
        max_iterations=1 if once else None,
    )
    click.echo(
        f"watch: exited after {result.iterations} iteration(s), {result.drift_events} drift event(s), "
        f"{result.unverified} not verified.",
        err=True,
    )
    # `--once` is the form the help offers for cron and CI, and it exited 0
    # after printing a drift, so a job built on it could never fail.
    if once and result.drift_events:
        sys.exit(EXIT_FINDINGS)
    if once and result.unverified:
        sys.exit(EXIT_ERROR)


@cli.command("notify")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option(
    "--config",
    "config_path",
    type=click.Path(),
    default=None,
    help=(
        "Your notify config: the sinks, and the environment variables their credentials "
        "and URL come from. Default: notify.yaml in AAK_HOME (~/.agent-audit-kit). A "
        ".aak-notify.yaml in PATH is never read unless this option names it."
    ),
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Run a scan and print which sinks would have been notified, without making network calls.",
)
@click.option(
    "--include-advisory", is_flag=True, default=False,
    help="Also send the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory "
         "does; the config's include-advisory does the same.",
)
def notify_cmd(path: str, config_path: str | None, dry_run: bool, include_advisory: bool) -> None:
    """Run a scan and dispatch findings to configured notification sinks.

    Slack incoming webhooks, PagerDuty Events API v2, Linear and Jira Cloud
    issues, a Teams Workflows webhook, and a generic webhook signed with
    HMAC-SHA256. Closes #66. The sinks come from --config or notify.yaml in
    AAK_HOME (~/.agent-audit-kit), never from the scanned directory.
    """
    from agent_audit_kit.integrations import (
        NotifyConfigError,
        load_notify_config,
        resolve_notify_config,
        run_notify,
    )
    from agent_audit_kit.integrations.notify import _gated

    project_root = Path(path)
    try:
        cfg_path, note = resolve_notify_config(project_root, Path(config_path) if config_path else None)
    except NotifyConfigError as exc:
        click.echo(f"notify: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if note:
        click.echo(f"notify: {note}", err=True)

    try:
        cfg = load_notify_config(cfg_path)
    except (ValueError, RuntimeError) as exc:  # a bad entry, or a variable it names is unset
        click.echo(f"notify: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if not cfg.sinks:
        click.echo("notify: config has no sinks configured.", err=True)
        sys.exit(EXIT_ERROR)

    policy_run = _project_policy(project_root)
    result = run_scan(project_root=project_root, **_project_scan_args(project_root, policy_run))
    _project_suppressions(result, project_root, include_advisory=include_advisory, policy_run=policy_run)
    if result.advisory_hidden:
        click.echo(f"notify: {advisory_hidden_line(result.advisory_hidden)}", err=True)

    if dry_run:
        for sink in cfg.sinks:
            gated = _gated(result.findings, sink.min_severity)
            click.echo(
                f"  [dry-run] {sink.kind}: would post {len(gated)} finding(s) "
                f"at or above {sink.min_severity.name}",
            )
        return

    try:
        sent = run_notify(result, cfg, project_root=project_root)
    except RuntimeError as exc:
        click.echo(f"notify: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    for kind, count in sent.items():
        click.echo(f"  {kind}: posted {count} finding(s)")


@cli.command("export-rules")
@click.version_option(version=__version__)
@click.option("--out", "-o", "output_file", type=click.Path(), required=True,
              help="Path to write the signable rule bundle JSON.")
def export_rules_cmd(output_file: str) -> None:
    """Write a deterministic JSON bundle of every rule (for Sigstore signing)."""
    from agent_audit_kit.bundle import write_bundle

    try:
        digest = write_bundle(Path(output_file))
    except OSError as exc:
        click.echo(f"Error: cannot write {output_file}: {exc.strerror or exc}", err=True)
        sys.exit(EXIT_ERROR)
    click.echo(f"wrote {output_file}")
    click.echo(f"sha256={digest}")


@cli.command("scanners")
@click.version_option(version=__version__)
@click.option("--json", "as_json", is_flag=True,
              help="Emit the scanner manifest as JSON (count + module/name list).")
def scanners_cmd(as_json: bool) -> None:
    """List the scanner modules the engine runs — reproduces SCANNER_COUNT.

    The count is derived from this list (and the committed `scanners.json`), not
    asserted, so anyone can check it: `agent-audit-kit scanners --json`.
    """
    import json as _json

    from agent_audit_kit.engine import scanner_manifest

    manifest = scanner_manifest()
    if as_json:
        click.echo(_json.dumps({"count": len(manifest), "scanners": manifest},
                               indent=2, sort_keys=True))
    else:
        for entry in manifest:
            click.echo(f"{entry['module']:38s} {entry['name']}")
        click.echo(f"\n{len(manifest)} scanner modules")


@cli.command("verify-bundle")
@click.version_option(version=__version__)
@click.argument("bundle", type=click.Path(exists=True, dir_okay=False))
@click.option("--signature", "-s", "sig_path", type=click.Path(exists=True, dir_okay=False),
              default=None, help="The Sigstore bundle published beside it, e.g. rules.json.sigstore.json.")
@click.option("--tag", default=None,
              help="Release tag the file came from (vX.Y.Z): pins the signer to that release. "
                   "Without it, release.yml on any version tag is accepted.")
@click.option("--offline", is_flag=True, default=False,
              help="Use the trust root bundled with sigstore instead of refreshing it.")
def verify_bundle_cmd(bundle: str, sig_path: str | None, tag: str | None, offline: bool) -> None:
    """Verify a release file's SHA-256, or its Sigstore signature and signer."""
    from agent_audit_kit.bundle import verify_bundle

    ok, message = verify_bundle(Path(bundle), Path(sig_path) if sig_path else None, tag=tag, offline=offline)
    click.echo(message)
    if not ok:
        sys.exit(EXIT_ERROR)


@cli.command("vex")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option(
    "--format",
    "vex_format",
    type=click.Choice(["openvex"]),
    default="openvex",
    help=(
        "VEX format. Only `openvex` today; the flag exists so a CSAF arm can "
        "be added later without a breaking change to the command's shape."
    ),
)
@click.option("--output", "-o", "output_file", type=click.Path(), default=None,
              help="Write the VEX document to file (defaults to stdout).")
def vex_cmd(path: str, vex_format: str, output_file: str | None) -> None:
    """Emit an OpenVEX v0.2.0 exploitability document for the scanned project.

    Products are the same purls `agent-audit-kit sbom` emits, so the two
    documents join on purl. Statuses are limited to `affected`, `fixed` and
    `under_investigation`: `not_affected` needs a reachability justification a
    static config scan cannot establish, so this emitter never claims it.

    This is an evidence command, not a gate. It exits 0 on a clean emit
    regardless of what the scan found.
    """
    from agent_audit_kit.output.vex import emit_openvex

    project = Path(path)
    result = run_scan(project)
    payload = emit_openvex(project, result)
    if output_file:
        write_report(output_file, payload, project)
        click.echo(f"VEX document written to {output_file}", err=True)
    else:
        click.echo(payload)


@cli.command("report")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option(
    "--framework",
    required=True,
    type=click.Choice(REPORT_CHOICES),
    help="Compliance framework to format for. 'standards-crosswalk' emits the "
         "static rule → NSA MCP CSI + OWASP Agentic Top-10 mapping (no scan).",
)
@click.option(
    "--format",
    "report_format",
    type=click.Choice(["pdf", "text"]),
    default=None,
    help="pdf or text. Without --format: pdf when reportlab is installed, else text. "
    "PDF output needs the pdf extra: pip install 'agent-audit-kit[pdf]'.",
)
@click.option("--output", "-o", "output_file", type=click.Path(), default=None)
@click.option(
    "--include-advisory", is_flag=True, default=False,
    help="Also map the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory "
         "does; the config's include-advisory does the same.",
)
def report_cmd(
    path: str, framework: str, report_format: str | None, output_file: str | None, include_advisory: bool,
) -> None:
    """Produce a compliance report for your own review (EU AI Act Article 15 etc.).

    Without --output, the PDF (or, without reportlab and without --format, the text
    version, with a NOTE saying so) goes into the current directory; exits 2,
    leaving that file as it was, when it cannot be written inside the directory, for
    instance because it is a link that leads out of it. An explicit --format pdf
    without reportlab exits 2 before scanning and writes nothing.
    """
    # The standards crosswalk is a static rule→control mapping — no scan needed.
    if framework == "standards-crosswalk":
        from agent_audit_kit.output.crosswalk import render_markdown, render_text

        text = render_text() if report_format == "text" else render_markdown()
        if output_file:
            write_report(output_file, text, None)
            click.echo(f"wrote {output_file}", err=True)
        else:
            click.echo(text)
        return

    from agent_audit_kit.fix import _PartlyWritten
    from agent_audit_kit.output.pdf_report import (
        PDF_EXTRA_INSTALL, ReportWriteError, emit_pdf, emit_pdf_in, _text_report, reportlab_installed,
    )

    # Asked for a PDF by name: a text file in its place, exit 0, read as success to
    # anything that only checks the exit code, so say what to install and stop.
    if report_format == "pdf" and not reportlab_installed():
        click.echo(f"PDF output needs reportlab: {PDF_EXTRA_INSTALL}, or pass --format text.", err=True)
        sys.exit(EXIT_ERROR)

    project = Path(path)
    # The custom rules the project's .agent-audit-kit.yml lists, as `aak scan` runs them.
    from agent_audit_kit.commands._common import _load_config
    from agent_audit_kit.custom_rules import load_for_scan
    from agent_audit_kit.custom_rules.evaluate import SCANNER_NAME
    from agent_audit_kit.engine import _refused_file_findings
    from agent_audit_kit.rules import lookup

    import yaml

    try:
        config = _load_config(None, project)
        custom = load_for_scan(config, project)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        click.echo(f"Error: .agent-audit-kit.yml: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    with lookup.active(custom.rules):
        policy_run = _project_policy(project)
        if policy_run.tree is not None:
            from agent_audit_kit.config_tree import load_custom

            lookup.hold(load_custom(policy_run.tree, custom).rules)
        result = run_scan(project_root=project, custom_rules=custom.rules, **_project_scan_args(project, policy_run))
        result.findings.extend(_refused_file_findings(SCANNER_NAME, custom.refused, project))
        # The advisory tier, as `aak scan --compliance` applies it (`rules/tiers.py`),
        # then the org policy's severity overrides, as `aak scan` applies them.
        try:
            _policy_scan.settle(policy_run, result, project, config, include=include_advisory, suppress=False)
        except Exception as exc:  # noqa: BLE001 - a malformed config exits 2, as for aak scan
            click.echo(f"Error: {exc}", err=True)
            sys.exit(EXIT_ERROR)
        if result.advisory_hidden:
            click.echo(advisory_hidden_line(result.advisory_hidden), err=True)
        if report_format != "text":
            if output_file:
                try:
                    ok, msg = emit_pdf(result, framework, Path(output_file), project)
                except OSError as exc:
                    click.echo(f"Cannot write the report: {exc.strerror or exc}.", err=True)
                    sys.exit(EXIT_ERROR)
            else:
                try:
                    # "." rather than the current directory's path, so the file is opened
                    # from the directory itself and no directory above it can move the write.
                    ok, msg = emit_pdf_in(result, framework, Path("."))
                except ReportWriteError as exc:
                    tail = "" if isinstance(exc.reason, _PartlyWritten) else f" {exc.name} was not changed."
                    click.echo(f"Cannot write the report: {exc}.{tail}", err=True)
                    sys.exit(EXIT_ERROR)
            click.echo(msg, err=True)
            if not ok and report_format == "pdf":
                # reportlab was found but did not import; the text version is written.
                sys.exit(EXIT_ERROR)
        else:
            text = _text_report(result, framework)
            if output_file:
                write_report(output_file, text, project)
                click.echo(f"wrote {output_file}", err=True)
            else:
                click.echo(text)


# ---------------------------------------------------------------------------
# v0.3.9 commands: coverage, pipelock import, parity report (inspect-ide is in commands/)
# ---------------------------------------------------------------------------


@cli.command("coverage")
@click.version_option(version=__version__)
@click.option(
    "--source",
    type=click.Choice(["ox", "prisma-airs"]),
    default="ox",
    help="Coverage source to report on.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "text", "badge"]),
    default="text",
)
@click.option("--output", "-o", "output_file", type=click.Path(), default=None)
@click.option(
    "--fail-under",
    type=float,
    default=None,
    help="Exit 1 if coverage_pct < threshold (CI use).",
)
def coverage_cmd(
    source: str, fmt: str, output_file: str | None, fail_under: float | None
) -> None:
    """Report how many entries of two hand-made lists AAK's rules cover.

    `ox` is a list of MCP disclosures from April 2026; `prisma-airs` is a list of
    attack types. OX Security and Palo Alto Networks did not publish, review or
    endorse either list.
    """
    import json

    def _ox_row(e: dict) -> str:
        rules = ", ".join(e["rules"]) or "—"
        mark = "✔" if e["covered"] else "✘"
        return f"  {mark} {e['cve']}: {e['title']} → {rules}"

    def _airs_row(e: dict) -> str:
        rules = ", ".join(e["aak_rule_ids"]) or "—"
        mark = "✔" if e["aak_rule_ids"] else "·"
        return f"  {mark} {e['airs_attack_id']} [{e['status']}]: {e['title']} → {rules}"

    if source == "ox":
        from agent_audit_kit.coverage import load_manifest, summarize as ox_summarize

        entries = load_manifest("ox")
        summary = ox_summarize(entries)
        label = "April 2026 MCP list"
        total_key = "total"
        item_renderer = _ox_row
        header = (
            f"April 2026 MCP disclosures (AAK's own list): "
            f"{summary['covered']}/{summary[total_key]} "
            f"({summary['coverage_pct']}%)"
        )
    else:
        from agent_audit_kit.translators.prisma_airs import summarize as airs_summarize

        summary = airs_summarize()
        label = "AI attack types list"
        total_key = "total_static"
        item_renderer = _airs_row
        header = (
            f"AI attack types (AAK's own list, static-relevant only): "
            f"{summary['covered']}/{summary[total_key]} "
            f"({summary['coverage_pct']}%)"
        )

    if fmt == "json":
        text = json.dumps(summary, indent=2, sort_keys=True)
    elif fmt == "badge":
        pct = summary["coverage_pct"]
        colour = "green" if pct >= 90 else ("yellow" if pct >= 70 else "red")
        text = json.dumps(
            {
                "schemaVersion": 1,
                "label": label,
                "message": f"{pct}%",
                "color": colour,
            },
            indent=2,
        )
    else:
        lines = [header, ""]
        for entry in summary["entries"]:
            lines.append(item_renderer(entry))
        text = "\n".join(lines) + "\n"

    if output_file:
        write_report(output_file, text, None)
        click.echo(f"wrote {output_file}", err=True)
    else:
        click.echo(text)

    if fail_under is not None and summary["coverage_pct"] < fail_under:
        click.echo(
            f"coverage {summary['coverage_pct']}% < --fail-under {fail_under}%",
            err=True,
        )
        sys.exit(EXIT_FINDINGS)


@cli.group("pipelock")
def pipelock_cmd() -> None:
    """Pipelock policy DSL bridge (translate to .agent-audit-kit.yml)."""


@pipelock_cmd.command("import")
@click.argument(
    "policy_path",
    type=click.Path(exists=True, file_okay=True, dir_okay=False, resolve_path=True),
)
@click.option("--output", "-o", "output_file", type=click.Path(), default=None)
@click.option("--dry-run", is_flag=True, default=False)
def pipelock_import_cmd(
    policy_path: str, output_file: str | None, dry_run: bool
) -> None:
    """Translate a Pipelock v2.3 YAML policy → .agent-audit-kit.yml.

    Without --output, the result goes to .agent-audit-kit.yml in the current
    directory; exits 2, leaving that file as it was, when it cannot be written
    inside the directory, for instance because it is a link that leads out of it.
    """
    from agent_audit_kit.fix import _as_written, _PartlyWritten, _write_inside_project
    from agent_audit_kit.translators.pipelock import translate

    policy = Path(policy_path)
    out_text = translate(policy)
    if dry_run:
        click.echo(out_text)
        return
    if output_file:
        # Like `scan -o`: checked inside the current directory, as named elsewhere.
        target = Path(output_file)
        write_report(target, out_text, None)
    else:
        # The default target is whatever the current directory holds under this
        # name, which a cloned repository decides: `Path.write_text` followed a link
        # there out of the project, created the file behind a dangling one and
        # blocked forever on a FIFO. It is written as `aak fix` writes, with the
        # current directory as the project, and by its relative name, so it is
        # opened from the directory itself and no directory above it can move it.
        target = Path(".agent-audit-kit.yml")
        refused = _write_inside_project(target, _as_written(out_text), Path("."))
        if refused is not None:
            tail = "" if isinstance(refused, _PartlyWritten) else f" {target} was not changed."
            click.echo(f"Cannot import the policy: {refused}.{tail}", err=True)
            sys.exit(EXIT_ERROR)
    click.echo(f"wrote {target}", err=True)


@cli.command("parity")
@click.version_option(version=__version__)
@click.argument(
    "subcommand", type=click.Choice(["report"]), default="report"
)
@click.option(
    "--dimension", default="model", help="Bucket key (default: model)."
)
@click.option(
    "--metric", default="price", help="Metric to compare (default: price)."
)
@click.option(
    "--max-drift-pct",
    type=float,
    default=1.5,
    help="Allowed per-bucket drift from overall mean (default 1.5%).",
)
@click.option("--window", default=None, help="Rolling window: e.g. 7d, 24h, 60m.")
def parity_cmd(
    subcommand: str,
    dimension: str,
    metric: str,
    max_drift_pct: float,
    window: str | None,
) -> None:
    """Report on @aak.parity.check invocations (Project-Deal-class drift)."""
    import json

    from agent_audit_kit.parity import report

    window_seconds: float | None = None
    if window:
        unit = window[-1]
        try:
            n = float(window[:-1])
        except ValueError:
            click.echo(f"Invalid --window: {window}", err=True)
            sys.exit(EXIT_ERROR)
        window_seconds = n * {"d": 86400, "h": 3600, "m": 60, "s": 1}.get(unit, 1)

    try:
        out = report(
            dimension=dimension,
            metric=metric,
            window_seconds=window_seconds,
            max_drift_pct=max_drift_pct,
        )
    except Exception as exc:  # noqa: BLE001 — surface as exit code 1 with a message
        click.echo(f"parity {subcommand}: {type(exc).__name__}: {exc}", err=True)
        sys.exit(EXIT_FINDINGS)
    click.echo(json.dumps(out, indent=2, default=str))


# ---------------------------------------------------------------------------
# v0.3.10 commands: watch, rule lint  (score gained --aivss above)
# ---------------------------------------------------------------------------


@cli.command("watch-cve")
@click.version_option(version=__version__)
@click.option(
    "--feeds",
    default="nvd",
    help="Comma-separated feed IDs. Available: nvd (NVD 2.0 API; network only with --online).",
)
@click.option(
    "--online",
    is_flag=True,
    default=False,
    help="Allow the nvd feed to fetch from the network. Off by default so CI and "
    "offline runs never make a network call; without it the nvd feed reads its "
    "on-disk cache.",
)
# Hidden, and exits 2 on any value: it named three sinks that only printed the
# payload to stderr. Kept one more release so an old script hears why.
@click.option("--emit", default=None, hidden=True)
@click.option("--interval-seconds", type=int, default=1800)
@click.option("--max-iterations", type=int, default=0, help="0 = run forever.")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Print new entries without recording them as seen, so the next run prints them again.",
)
def watch_cve_cmd(
    feeds: str,
    online: bool,
    emit: str | None,
    interval_seconds: int,
    max_iterations: int,
    dry_run: bool,
) -> None:
    """[experimental] Poll the NVD feed and print each CVE not seen before.

    One feed: nvd (the NVD 2.0 API). Its network call is opt-in behind --online;
    without that flag the feed reads its on-disk cache, so a default run never
    touches the network. Each new CVE goes to stdout as one line of JSON, to pipe
    into a notifier. An unknown feed id exits 2. Distinct from `aak watch` (the
    pin-drift monitor)."""
    from agent_audit_kit.feeds import run_watch as run_feed_watch

    feed_ids = [f.strip() for f in feeds.split(",") if f.strip()]
    rc = run_feed_watch(
        feed_ids=feed_ids,
        emit=emit,  # set only by an old script; run_watch then exits 2 and says why
        interval_seconds=interval_seconds,
        max_iterations=max_iterations,
        dry_run=dry_run,
        online=online,
    )
    sys.exit(rc)


def _replace_unencodable_output() -> None:
    """Let stdout and stderr write what their encoding cannot spell as `?`.

    On Windows, output sent to a pipe or a file is encoded with the ANSI code
    page (cp1252 and the like), which has no emoji, so `aak scan . > out.txt`,
    and a CI step reading the console report, stopped with UnicodeEncodeError
    on the first severity label. A UTF-8 stream, and a Windows console, which
    Python writes as UTF-16, are left as they are.
    """
    import codecs

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = getattr(stream, "encoding", None) or "utf-8"
        try:
            if reconfigure is None or codecs.lookup(encoding).name == "utf-8":
                continue
            reconfigure(errors="replace")
        except (LookupError, ValueError, OSError):
            continue


def main() -> None:
    """The console scripts' entry point: `cli`, after `_replace_unencodable_output`."""
    _replace_unencodable_output()
    cli()


if __name__ == "__main__":
    main()
