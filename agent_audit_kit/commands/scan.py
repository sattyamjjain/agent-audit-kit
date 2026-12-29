"""The ``scan`` command: argument surface, orchestration, and reporting.

Moved out of ``cli.py`` verbatim for issue #701 — 440 lines, a quarter of that
file, for one of its 23 commands. Nothing about the command's behaviour or its
``--help`` output changes: the option decorators, the docstring and the parameter
names are the same objects in a different file, and ``cli`` registers the command
with ``add_command`` instead of the ``@cli.command`` decorator so the import runs
one way only.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands import _policy_scan, _suppress
from agent_audit_kit.commands._help import SectionedCommand
from agent_audit_kit.commands._live_options import live_options, live_settings
from agent_audit_kit.commands._config_keys import DEFAULT_MAX_SCAN_TIME, SCAN_FORMATS, config_warnings, given_params
from agent_audit_kit.commands._common import (
    DEFAULT_FAIL_ON,
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_PASS,
    FAIL_ON_CHOICES,
    SARIF_SUPPRESSED_CHOICES,
    SEVERITY_MAP,
    _apply_config_defaults,
    _load_config,
    _to_list,
    write_report,
)
from agent_audit_kit.engine import run_scan
from agent_audit_kit.live.options import LiveOptions
from agent_audit_kit.malicious_feed import DEFAULT_MAX_FEED_AGE_DAYS, stale_feed_warnings
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output.frameworks import COMPLIANCE_CHOICES
from agent_audit_kit.output.notices import advisory_hidden_line, no_agent_surface_notice, policy_line
from agent_audit_kit.policy.merge import layered_config, operator_settings
from agent_audit_kit.rules import lookup
from agent_audit_kit.sarif.fingerprints import LineCache

if TYPE_CHECKING:
    from agent_audit_kit.custom_rules.loader import Loaded
    from agent_audit_kit.live.run import LiveReport

__all__ = ["scan_cmd"]

# The last line of the gate's FAILED block when no --fail-on, --ci or config
# `fail-on` set the threshold, so a CI job that broke on the upgrade to 0.7.0
# says why.
DEFAULT_FAIL_ON_LINE = (
    f"This run used the default --fail-on {DEFAULT_FAIL_ON}; pass --fail-on none to report without failing."
)


def _parse_extra_reports(values: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """`--extra-report FORMAT=PATH` values as (format, path) pairs.

    Raises:
        click.BadParameter: a value is not FORMAT=PATH with a `--format` value
            and a path, or two name the same file (exit 2, before the scan).
    """
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for value in values:
        fmt, sep, target = value.partition("=")
        if not sep or not target.strip():
            raise click.BadParameter(f"{value!r} is not FORMAT=PATH", param_hint="'--extra-report'")
        if fmt not in SCAN_FORMATS:
            raise click.BadParameter(
                f"{fmt!r} is not a report format; use one of {', '.join(SCAN_FORMATS)}",
                param_hint="'--extra-report'",
            )
        key = str(Path(target).absolute())
        if key in seen:
            raise click.BadParameter(f"{target} is named twice", param_hint="'--extra-report'")
        seen.add(key)
        pairs.append((fmt, target))
    return tuple(pairs)


@click.command("scan", cls=SectionedCommand)
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(list(SCAN_FORMATS)),
    default="console",
    help=(
        "Output format. json writes the current JSON report version and json-v1 names version 1 (the same "
        "document today); compact is a short JSON summary for an agent to read (the worst 25 findings, then counts); "
        "junit is JUnit XML for a CI test tab; gitlab-sast is a GitLab SAST report (schema 15.2.4); csv is one row "
        "per finding; html is one self-contained page that loads nothing and runs no script."
    ),
)
@click.option("--severity", "min_severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="low", help="Minimum severity to report.")
@click.option("--output", "-o", "output_file", type=click.Path(), default=None, help="Write report to file.")
@click.option(
    "--extra-report",
    "extra_report",
    multiple=True,
    metavar="FORMAT=PATH",
    callback=lambda _ctx, _param, value: _parse_extra_reports(value),
    help=(
        "Also write this run's findings as FORMAT to PATH (repeatable), e.g. --format sarif -o aak.sarif "
        "--extra-report junit=aak-junit.xml --extra-report html=aak.html; every file holds the same findings. "
        "Command line only."
    ),
)
@click.option(
    "--airlock-policy-out",
    "airlock_policy_out",
    type=click.Path(dir_okay=False),
    default=None,
    metavar="FILE",
    help=(
        "Also write a starter agent-airlock policy (TOML) from this run's findings to FILE, which must not exist: "
        "deny entries for the tools and capabilities the scan flagged, and an empty allowlist for you to fill. "
        "It never allows a tool or a server. Command line only."
    ),
)
@click.option(
    "--include-user-config", is_flag=True, default=False,
    help="Also read this user's agent configs for every client `aak discover --list-surfaces` lists, "
         "the npx and uv launcher caches, the editor extension folders, and the version of this "
         "user's LM Studio.",
)
@click.option(
    "--machine", is_flag=True, default=False,
    help="Scan this machine's agent configs instead of a project: every client's user configs and "
         "the machine-wide ones `aak discover --list-surfaces` lists, the launcher caches, the "
         "extension folders and the installed LM Studio's version. Offline; takes no PATH.",
)
@click.option("--ignore-paths", default=None, help="Comma-separated paths to skip.")
@click.option(
    "--stdin", "from_stdin", is_flag=True, default=False,
    help="With --as PATH: check the content on stdin as the file PATH below the scanned directory would hold "
         "it, with the scanners that read its kind (as aak check-file --stdin does).",
)
@click.option(
    "--as", "as_path", default=None, metavar="PATH",
    help="With --stdin: the path below the scanned directory the content is checked as (.mcp.json, "
         ".claude/settings.json, ...).",
)
@click.option("--rules", default=None, help="Comma-separated rule IDs to run (default: all).")
@click.option("--exclude-rules", default=None, help="Comma-separated rule IDs to skip.")
@click.option(
    "--custom-rules",
    "custom_rules",
    multiple=True,
    default=(),
    metavar="PATH",
    help=(
        "Also run the custom rules in this rule file, folder of rule files or glob (repeatable), beside those "
        "`custom-rules` names in .agent-audit-kit.yml. See docs/custom-rules.md."
    ),
)
@click.option(
    "--preset",
    "preset",
    default=None,
    help=(
        "Activate a curated rule preset (yaml under agent_audit_kit/presets/). "
        "Equivalent to passing --rules with the preset's rule list. "
        "Example: --preset mcp-ox-2026-04."
    ),
)
@click.option(
    "--profile",
    "profile",
    default=None,
    help=(
        "Alias for --preset — a curated readiness profile. "
        "Example: --profile mcp-2026-07-28 (the checks for the MCP 2026-07-28 revision)."
    ),
)
@click.option(
    "--fail-on",
    type=click.Choice(FAIL_ON_CHOICES),
    default=None,
    help=(
        f"Exit 1 if any finding is at or above this severity. Default: the config's fail-on, else "
        f"{DEFAULT_FAIL_ON} (it was none before 0.7.0); none never fails."
    ),
)
@click.option(
    "--allow-scanner-failure",
    is_flag=True,
    default=False,
    help=(
        "Exit 0 even when a scanner did not finish every file, whether it "
        "crashed or refused a file it could not parse safely, or --llm-scan "
        "left a tool unanalyzed. Off by default: such a run is incomplete, and "
        "an incomplete scan that exits 0 is indistinguishable from a clean one "
        "(issue #743)."
    ),
)
@click.option(
    "--max-feed-age",
    "max_feed_age",
    type=click.IntRange(min=0),
    default=None,
    metavar="DAYS",
    help=(
        "Call the malicious-release and advisory feeds stale when they are older than DAYS "
        f"days (default {DEFAULT_MAX_FEED_AGE_DAYS}): the console prints a line and the SARIF "
        "run a notification, a NOTE for the copy bundled with this release and a WARNING for a "
        "cached copy or an unreadable feed. 0 turns the age test off (a feed of unknown age is "
        "still stale). `agent-audit-kit update` refreshes both."
    ),
)
@click.option(
    "--max-scan-time",
    "max_scan_time",
    type=click.IntRange(min=0),
    default=None,
    metavar="SECONDS",
    help=(
        f"Stop the scanners once SECONDS have passed (default {DEFAULT_MAX_SCAN_TIME}; 0: no limit). "
        "No scanner starts after that, and one still running stops at its next file read; each is "
        "reported as AAK-INTERNAL-SCANNER-FAIL with none of its findings, so the scan is INCOMPLETE "
        "and exits 1 (see --allow-scanner-failure)."
    ),
)
@click.option(
    "--fail-on-stale-feed",
    is_flag=True,
    default=False,
    help="Exit 2 after writing the report when the malicious-release or advisory feed is stale (see --max-feed-age).",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(),
    default=None,
    help="Path to .agent-audit-kit.yml config file.",
)
@click.option(
    "--ci",
    is_flag=True,
    default=False,
    help="CI mode shorthand: sets format=sarif, fail-on=high, output=agent-audit-results.sarif.",
)
@click.option("--verbose", "-v", is_flag=True, default=False, help="Show detailed scan progress.")
@click.option("--score", "show_score", is_flag=True, default=False, help="Show security score and grade.")
@click.option("--owasp-report", is_flag=True, default=False, help="Show OWASP coverage matrix.")
@click.option("--compliance", default=None, type=click.Choice(COMPLIANCE_CHOICES), help="Print a compliance report for this framework instead of the findings (the frameworks `aak report --framework` takes); aicm writes the CSA AI Controls Matrix as CSV.")
@click.option(
    "--include-advisory",
    "include_advisory",
    is_flag=True,
    default=False,
    help=(
        "Also list the findings of advisory-tier rules, posture checks that fire on nearly every config "
        "(AAK-MCP-ATTEST-001), which the report otherwise counts and leaves out, as do the score and "
        "--fail-on. Their severity is unchanged; naming such a rule in --rules lists it too."
    ),
)
@click.option("--verify-secrets", is_flag=True, default=False, help="Actively verify whether detected Anthropic, OpenAI, GitHub and GitLab keys are live (makes network calls; AWS and GCP keys are reported but not checked).")
@click.option(
    "--probe-tls",
    "probe_tls",
    is_flag=True,
    default=False,
    help=(
        "Send one TLS 1.3 ClientHello offering X25519MLKEM768 and X25519 to each https MCP server and "
        "Agent Card URL the project names (up to 10 endpoints, 5 s each, connecting directly), and report "
        "one that chose a classical group (AAK-PQC-PROBE-001, INFO). Makes network connections; only the "
        "host name goes out. Command line only: .agent-audit-kit.yml cannot turn it on."
    ),
)
@click.option("--diff", "diff_base", default=None, help="Only report findings in files changed since BASE_REF (e.g., HEAD~1, main), untracked files included. If git cannot answer (not a repository, unknown ref), every finding is reported and a warning says so.")
@click.option("--llm-scan", is_flag=True, default=False, help="Ask the model chosen with --llm whether each tool's metadata (MCP config tools, *tools*.json, Python and TypeScript tool registrations, SKILL.md) tries to manipulate the agent (opt-in; sends that text to the provider).")
@click.option(
    "--sessions",
    default=None,
    type=click.Path(exists=True),
    help=(
        "Session transcript file or directory to run the session-scoped rules over "
        "(AAK-AGENT-COMPOSE-002). Reads OpenAI Agents SDK run traces, LangGraph "
        "checkpoint/thread state, raw JSONL of {tool, args, ts}, and AAK's own "
        "*.session.json."
    ),
)
@click.option(
    "--llm",
    "llm_model",
    default="ollama/gemma2:2b",
    help=(
        "Model for --llm-scan. The prefix selects the provider: claude-* "
        "(Anthropic, ANTHROPIC_API_KEY; e.g. claude-haiku-5-5, claude-sonnet-5-5), "
        "gpt-* (OpenAI, OPENAI_API_KEY), gemini-* (Google, GEMINI_API_KEY), or "
        "ollama/<model> (local Ollama daemon, the default; nothing leaves the machine)."
    ),
)
@click.option(
    "--strict-loading",
    is_flag=True,
    default=False,
    help="Fail loudly if any optional scanner module cannot be imported. Default: silently skip.",
)
@click.option(
    "--advisories",
    "advisories_repo",
    default=None,
    help="Open private GitHub Security Advisories for each CRITICAL finding "
         "against the given repo (owner/name). Requires 'gh' CLI auth.",
)
@click.option(
    "--advisories-dry-run",
    is_flag=True,
    default=False,
    help="With --advisories, preview the advisory payloads without creating them.",
)
@click.option(
    "--step-summary/--no-step-summary",
    "step_summary",
    default=True,
    help="Append a Markdown findings table to $GITHUB_STEP_SUMMARY when running inside GitHub Actions. Default: on.",
)
@click.option(
    "--pr-summary-out",
    "pr_summary_out",
    type=click.Path(),
    default=None,
    help="Also write the Markdown PR-comment body to this path (used by the Docker action).",
)
@click.option(
    "--fingerprint-strategy",
    "fingerprint_strategy",
    type=click.Choice(["auto", "line-hash", "disabled"]),
    default="auto",
    help="SARIF fingerprint mode. 'auto' (default) emits content-hash when source is co-located, else location-hash — matches GitHub Code Scanning's de-dup expectation. 'line-hash' forces the content-hash code path; 'disabled' emits none.",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    default=False,
    help="With --format console, suppress header / summary / tips and only print findings (closes #13).",
)
@click.option(
    "--group-by",
    "group_by",
    type=click.Choice(["auto", "severity", "rule"]),
    default="auto",
    help=(
        "With --format console: severity prints one block per finding, rule prints one block per rule "
        "with a line per finding, and auto (the default) picks rule above 50 findings."
    ),
)
@click.option(
    "--baseline",
    "baseline",
    type=click.Path(dir_okay=False),
    default=None,
    metavar="FILE",
    help=(
        "Suppress the findings recorded in FILE (a baseline from --create-baseline, or a SARIF report "
        "from an earlier run) and report only new ones. A finding is matched on its rule, path and the "
        "fingerprint of its flagged line, so lines added above it do not reopen it. The config's "
        "`baseline` key does the same, read relative to the scanned directory."
    ),
)
@click.option(
    "--create-baseline",
    "create_baseline",
    type=click.Path(dir_okay=False),
    default=None,
    metavar="FILE",
    help=(
        "Write every open finding, at every severity, to FILE and exit 0 whatever --fail-on says "
        "(an incomplete scan still exits 1). Commit FILE, then pass --baseline FILE or set `baseline:` "
        "in .agent-audit-kit.yml. Not with --diff or --baseline."
    ),
)
@click.option(
    "--no-suppressions",
    "no_suppressions",
    is_flag=True,
    default=False,
    help=(
        "Ignore aak-ignore comments, waivers and the baseline, and report every finding: for a "
        "repository you did not write, whose comments and config are its author's claims. Command line only."
    ),
)
@click.option(
    "--show-suppressed",
    "show_suppressed",
    is_flag=True,
    default=False,
    help="With --format console, list the suppressed findings in a section of their own.",
)
@click.option(
    "--sarif-suppressed",
    "sarif_suppressed",
    type=click.Choice(list(SARIF_SUPPRESSED_CHOICES)),
    default=None,
    help=(
        "SARIF: keep suppressed findings as results carrying suppressions[] (include, the default) or "
        "leave them out (omit). GitHub code scanning ignores suppressions[] and opens an alert for each, "
        "so the GitHub Action passes omit."
    ),
)
@click.option(
    "--org-policy",
    "org_policy",
    default=None,
    metavar="SOURCE",
    help=(
        "Run under an organization's policy: a path, or an https URL pinned with #sha256=<hex>. Its defaults sit "
        "under .agent-audit-kit.yml, its floor holds the gate, severity, feed age, locked rules, ignored paths and "
        "waivers to what it sets, and its allow and deny lists report MCP servers, hosts and packages "
        "(AAK-ORGPOLICY-*). Default: AAK_ORG_POLICY, else the config's extends. Command line only. See "
        "docs/how-to/org-policy.md."
    ),
)
@click.option(
    "--allow-policy-fetch",
    "allow_policy_fetch",
    is_flag=True,
    default=False,
    help=(
        "Download an org policy named by an https URL (10 s, 1 MB, public addresses only) when it is not in the "
        "cache. Command line only: neither the config nor the policy can turn it on."
    ),
)
@click.option(
    "--require-policy-sha256",
    "require_policy_sha256",
    default=None,
    metavar="HEX",
    help="Exit 2 unless the org policy in force has this SHA-256 (no policy counts as a mismatch). Command line only.",
)
@click.option(
    "--list-configs",
    "list_configs",
    is_flag=True,
    default=False,
    help=(
        "Print the .agent-audit-kit.yml files below PATH, the directory each governs and what each sets, then "
        "exit without scanning. See docs/monorepo.md."
    ),
)
@click.option(
    "--split-by-config",
    "split_by_config",
    is_flag=True,
    default=False,
    help=(
        "SARIF: write one run for the root and one for each nested .agent-audit-kit.yml, each with its own "
        "automationDetails.id (agent-audit-kit/<directory>/), so code scanning tracks each package's alerts "
        "apart. Command line only."
    ),
)
@live_options
def scan_cmd(
    path: str,
    output_format: str,
    min_severity: str,
    output_file: str | None,
    extra_report: tuple[tuple[str, str], ...],
    airlock_policy_out: str | None,
    include_user_config: bool,
    machine: bool,
    ignore_paths: str | None,
    from_stdin: bool,
    as_path: str | None,
    rules: str | None,
    exclude_rules: str | None,
    custom_rules: tuple[str, ...],
    preset: str | None,
    profile: str | None,
    fail_on: str | None,
    allow_scanner_failure: bool,
    max_feed_age: int | None,
    max_scan_time: int | None,
    fail_on_stale_feed: bool,
    config_path: str | None,
    ci: bool,
    verbose: bool,
    show_score: bool,
    owasp_report: bool,
    compliance: str | None,
    include_advisory: bool,
    verify_secrets: bool,
    probe_tls: bool,
    diff_base: str | None,
    llm_scan: bool,
    sessions: str | None,
    llm_model: str,
    strict_loading: bool,
    advisories_repo: str | None,
    advisories_dry_run: bool,
    step_summary: bool,
    pr_summary_out: str | None,
    fingerprint_strategy: str,
    quiet: bool,
    group_by: str,
    baseline: str | None,
    create_baseline: str | None,
    no_suppressions: bool,
    show_suppressed: bool,
    sarif_suppressed: str | None,
    org_policy: str | None,
    allow_policy_fetch: bool,
    require_policy_sha256: str | None,
    list_configs: bool,
    split_by_config: bool,
    live: bool,
    yes: bool,
    live_server: tuple[str, ...],
    live_timeout: int,
    live_env: tuple[str, ...],
    live_allow_private: bool,
    live_out: str | None,
) -> None:
    """Scan a project for MCP agent security vulnerabilities."""
    live_opts = live_settings(
        live=live, yes=yes, live_server=live_server, live_timeout=live_timeout, live_env=live_env,
        live_allow_private=live_allow_private, live_out=live_out, verbose=verbose,
    )
    if machine:
        if from_stdin or as_path:
            raise click.UsageError(
                "--machine and --stdin cannot be combined: --machine scans this machine's agent configs, "
                "--stdin --as checks one file's content"
            )
        if list_configs or split_by_config:
            raise click.UsageError(
                "--machine reads no project, so it has no nested configs to list or split by"
            )
        _check_machine_options(path_given=_given("path"), diff_base=diff_base, sessions=sessions,
                               llm_scan=llm_scan, probe_tls=probe_tls)
    if from_stdin or as_path:
        _check_stdin(
            path, as_path, from_stdin,
            rejected={
                "--llm-scan": llm_scan, "--diff": bool(diff_base), "--sessions": bool(sessions),
                "--verify-secrets": verify_secrets, "--probe-tls": probe_tls, "--compliance": bool(compliance),
                "--owasp-report": owasp_report, "--create-baseline": bool(create_baseline),
                "--advisories": bool(advisories_repo), "--ci": ci, "--baseline": bool(baseline),
                "--include-user-config": include_user_config, "--preset": bool(preset),
                "--profile": bool(profile), "--score": show_score, "--live": live,
                "--custom-rules": bool(custom_rules), "--extra-report": bool(extra_report),
                "--airlock-policy-out": bool(airlock_policy_out),
                "--org-policy": bool(org_policy), "--allow-policy-fetch": allow_policy_fetch,
                "--require-policy-sha256": bool(require_policy_sha256),
                "--list-configs": list_configs, "--split-by-config": split_by_config,
            },
            output_format=output_format, min_severity=min_severity, output_file=output_file, fail_on=fail_on,
            config_path=config_path, rules=rules, exclude_rules=exclude_rules, ignore_paths=ignore_paths,
            max_feed_age=max_feed_age, no_suppressions=no_suppressions, include_advisory=include_advisory,
        )
        return
    try:
        # Preset/profile → rules expansion. A preset (or its --profile alias)
        # narrows the rule set to a curated list; combining with --rules unions
        # both. --profile is a synonym for --preset; if both are given, their
        # rule lists union.
        preset_names = [p for p in (preset, profile) if p]
        if preset_names:
            from agent_audit_kit.presets import load_preset
            preset_rules: set[str] = set()
            for name in preset_names:
                preset_rules.update(load_preset(name))
            if rules:
                rules = ",".join(sorted(set(rules.split(",")) | preset_rules))
            else:
                rules = ",".join(sorted(preset_rules))
        # The custom rules `_run_scan` loads stay known to the reports and the gate
        # until it returns (`rules.lookup`).
        with lookup.scope():
            _run_scan(
                path=path,
                output_format=output_format,
                min_severity=min_severity,
                output_file=output_file,
                extra_reports=extra_report,
                airlock_policy_out=airlock_policy_out,
                include_user_config=include_user_config,
                machine=machine,
                ignore_paths=ignore_paths,
                rules=rules,
                exclude_rules=exclude_rules,
                fail_on=fail_on,
                allow_scanner_failure=allow_scanner_failure,
                max_feed_age=max_feed_age,
                max_scan_time=max_scan_time,
                fail_on_stale_feed=fail_on_stale_feed,
                config_path=config_path,
                ci=ci,
                verbose=verbose,
                show_score=show_score,
                owasp_report=owasp_report,
                compliance=compliance,
                include_advisory=include_advisory,
                verify_secrets=verify_secrets,
                probe_tls=probe_tls,
                diff_base=diff_base,
                llm_scan=llm_scan,
                sessions=sessions,
                llm_model=llm_model,
                strict_loading=strict_loading,
                advisories_repo=advisories_repo,
                advisories_dry_run=advisories_dry_run,
                step_summary=step_summary,
                pr_summary_out=pr_summary_out,
                fingerprint_strategy=fingerprint_strategy,
                quiet=quiet,
                group_by=group_by,
                baseline=baseline,
                create_baseline=create_baseline,
                no_suppressions=no_suppressions,
                show_suppressed=show_suppressed,
                sarif_suppressed=sarif_suppressed,
                live=live_opts,
                custom_rules=custom_rules,
                org_policy=org_policy,
                allow_policy_fetch=allow_policy_fetch,
                require_policy_sha256=require_policy_sha256,
                list_configs=list_configs,
                split_by_config=split_by_config,
            )
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)


def _check_stdin(
    path: str,
    as_path: str | None,
    from_stdin: bool,
    *,
    rejected: dict[str, bool],
    output_format: str,
    min_severity: str,
    output_file: str | None,
    fail_on: str | None,
    config_path: str | None,
    rules: str | None,
    exclude_rules: str | None,
    ignore_paths: str | None,
    max_feed_age: int | None,
    no_suppressions: bool,
    include_advisory: bool = False,
) -> None:
    """`aak scan PATH --stdin --as REL`: `aak check-file` on the content on stdin,
    checked as the file REL below PATH, with PATH as the project root."""
    from agent_audit_kit.commands.check_file import FORMATS, run_check
    from agent_audit_kit.fastpath import CONTENT_MAX_BYTES

    if not (from_stdin and as_path):
        raise click.UsageError("--stdin and --as go together: --stdin --as PATH checks the content on stdin as PATH")
    used = [flag for flag, on in rejected.items() if on]
    if used:
        raise click.UsageError(f"{', '.join(used)} cannot be combined with --stdin, which checks one file")
    if output_format not in FORMATS and output_format != "json-v1":
        raise click.UsageError(
            f"--format {output_format} cannot be combined with --stdin, which writes "
            f"{', '.join(FORMATS)} or json-v1 as aak check-file does"
        )
    rel = as_path.replace("\\", "/")
    if Path(as_path).is_absolute() or rel.startswith("/") or ".." in rel.split("/") or not rel.strip("/."):
        raise click.UsageError("--as takes a path below the scanned directory, such as .mcp.json")
    run_check(
        Path(path) / rel,
        content=sys.stdin.buffer.read(CONTENT_MAX_BYTES + 1),
        project_root=Path(path),
        output_format="json" if output_format in ("json", "json-v1") else output_format,
        min_severity=min_severity,
        fail_on=fail_on,
        config_path=config_path,
        rules=rules,
        exclude_rules=exclude_rules,
        ignore_paths=ignore_paths,
        max_feed_age=max_feed_age,
        no_suppressions=no_suppressions,
        output_file=output_file,
        include_advisory=include_advisory,
    )


def _given(name: str) -> bool:
    """Whether the current command's parameter `name` was given, not defaulted."""
    source = click.get_current_context().get_parameter_source(name)
    return source is not None and source is not click.core.ParameterSource.DEFAULT


def _check_machine_options(
    *, path_given: bool, diff_base: str | None, sessions: str | None, llm_scan: bool, probe_tls: bool,
) -> None:
    """`--machine` reads the surface table's user and system files, never a project
    tree, so the options that judge a project's files are usage errors beside it."""
    if path_given:
        raise click.UsageError(
            "--machine reads this machine's agent configs, not a project; drop PATH, "
            "or scan the project with --include-user-config"
        )
    clashing = [flag for flag, on in (
        ("--diff", diff_base), ("--sessions", sessions), ("--llm-scan", llm_scan), ("--probe-tls", probe_tls),
    ) if on]
    if clashing:
        raise click.UsageError(
            f"--machine cannot be combined with {', '.join(clashing)}, which judge a project's files; "
            "scan the project with --include-user-config instead"
        )


def _run_scan(
    *,
    path: str,
    output_format: str,
    min_severity: str,
    output_file: str | None,
    include_user_config: bool,
    ignore_paths: str | None,
    rules: str | None,
    exclude_rules: str | None,
    fail_on: str | None,
    allow_scanner_failure: bool,
    config_path: str | None,
    ci: bool,
    verbose: bool,
    show_score: bool,
    owasp_report: bool,
    compliance: str | None,
    verify_secrets: bool,
    diff_base: str | None,
    llm_scan: bool,
    llm_model: str,
    strict_loading: bool,
    sessions: str | None = None,
    advisories_repo: str | None = None,
    advisories_dry_run: bool = False,
    step_summary: bool = True,
    pr_summary_out: str | None = None,
    quiet: bool = False,
    group_by: str = "auto",
    fingerprint_strategy: str = "auto",
    max_feed_age: int | None = None,
    max_scan_time: int | None = None,
    fail_on_stale_feed: bool = False,
    probe_tls: bool = False,
    baseline: str | None = None,
    create_baseline: str | None = None,
    no_suppressions: bool = False,
    show_suppressed: bool = False,
    sarif_suppressed: str | None = None,
    machine: bool = False,
    live: LiveOptions | None = None,
    include_advisory: bool = False,
    custom_rules: tuple[str, ...] = (),
    extra_reports: tuple[tuple[str, str], ...] = (),
    airlock_policy_out: str | None = None,
    org_policy: str | None = None,
    allow_policy_fetch: bool = False,
    require_policy_sha256: str | None = None,
    list_configs: bool = False,
    split_by_config: bool = False,
) -> None:
    """Core scan logic, separated for clean exit-code handling."""
    from agent_audit_kit.output import ReportContext, render

    # What `--live` reaches beyond the project is the command line's choice alone:
    # the config's `include-user-config` widens the files read, never the servers started.
    live_user_config = include_user_config
    # `--include-advisory` as given, before the config's joins it: below a nested
    # config its own `include-advisory` decides unless this (or the floor) is on.
    cli_include_advisory = include_advisory

    # `--machine` reads this user's and the machine-wide agent configs; the home
    # directory is the root findings below it are named against, and its
    # `.agent-audit-kit.yml` is read only when `--config` names it.
    project_root = Path.home() if machine else Path(path)

    # --- CI shorthand overrides ---
    if ci:
        output_format = "sarif"
        fail_on = "high"
        output_file = output_file or "agent-audit-results.sarif"
    if output_file and any(Path(p).absolute() == Path(output_file).absolute() for _, p in extra_reports):
        raise click.UsageError(f"--extra-report names {output_file}, which -o (or --ci) already writes")
    _check_airlock_target(airlock_policy_out, output_file, extra_reports, list_configs=list_configs)

    # --- Config file loading ---
    config = _load_config(config_path, project_root) if config_path or not machine else {}
    for line in config_warnings(config, config_path or ".agent-audit-kit.yml"):
        click.echo(f"Warning: {line}", err=True)
    # Custom rules (`--custom-rules`, the config's `custom-rules`), loaded before the
    # suppressions so a waiver may name one, and held for the reports and the gate.
    custom = _load_custom_rules(config, project_root, config_path=config_path, cli_entries=custom_rules)
    # The org policy (`--org-policy`, `AAK_ORG_POLICY`, the config's `extends`), after the
    # custom rules so it may name one; its defaults sit under the config (`_policy_scan`).
    policy_run = _policy_scan.load(
        config, project_root, org_policy=org_policy, config_path=config_path,
        allow_fetch=allow_policy_fetch, require_sha256=require_policy_sha256,
    )
    layered = layered_config(config, policy_run.policy)
    merged_from: dict[str, str] = {}
    merged = _apply_config_defaults(
        layered,
        output_format=output_format,
        min_severity=min_severity,
        fail_on=fail_on,
        output_file=output_file,
        include_user_config=include_user_config,
        ignore_paths=ignore_paths,
        rules=rules,
        exclude_rules=exclude_rules,
        verbose=verbose,
        show_score=show_score,
        owasp_report=owasp_report,
        compliance=compliance,
        verify_secrets=verify_secrets,
        diff_base=diff_base,
        llm_scan=llm_scan,
        max_feed_age=max_feed_age,
        max_scan_time=max_scan_time,
        fail_on_stale_feed=fail_on_stale_feed,
        baseline=baseline,
        sarif_suppressed=sarif_suppressed,
        include_advisory=include_advisory,
        given=given_params(click.get_current_context(silent=True)),
        sources=merged_from,
        operator=operator_settings(policy_run.policy),
    )
    allow_scanner_failure = _policy_scan.clamp_settings(
        policy_run, config, merged, merged_from, allow_scanner_failure=allow_scanner_failure,
    )
    # Waivers, inline comments and the baseline (`agent_audit_kit.suppression`),
    # validated and loaded before the scan, so a malformed waiver or a missing
    # baseline exits 2 now rather than after the scan. The floor holds them once
    # the nested configs' have joined them, below.
    prepared_suppressions = _suppress.prepare(
        layered, project_root, merged,
        config_path=config_path, create_baseline=create_baseline, no_suppressions=no_suppressions,
    )

    # Unpack merged settings
    output_format = merged["output_format"]
    min_severity = merged["min_severity"]
    fail_on = merged["fail_on"]
    fail_on_default = merged["fail_on_default"]
    output_file = merged["output_file"]
    include_user_config = merged["include_user_config"]
    ignore_paths = merged["ignore_paths"]
    rules = merged["rules"]
    exclude_rules = merged["exclude_rules"]
    verbose = merged["verbose"]
    show_score = merged["show_score"]
    owasp_report = merged["owasp_report"]
    compliance = merged["compliance"]
    verify_secrets = merged["verify_secrets"]
    diff_base = merged["diff_base"]
    llm_scan = merged["llm_scan"]
    max_feed_age = merged["max_feed_age"]
    max_scan_time = merged["max_scan_time"]
    fail_on_stale_feed = merged["fail_on_stale_feed"]
    sarif_suppressed = merged["sarif_suppressed"]
    include_advisory = merged["include_advisory"]
    if split_by_config and output_format != "sarif" and all(fmt != "sarif" for fmt, _ in extra_reports):
        raise click.UsageError("--split-by-config shapes a SARIF report; add --format sarif or --extra-report sarif=PATH")
    if machine:
        # A config file named with --config may turn on a project-only option.
        _check_machine_options(path_given=False, diff_base=diff_base, sessions=None, llm_scan=llm_scan,
                               probe_tls=False)

    if verbose:
        where = "this machine's agent configs" if machine else str(project_root.resolve())
        click.echo(f"Scanning {where}...", err=True)

    parsed_rules, parsed_excludes, parsed_ignore = _policy_scan.clamp_lists(
        policy_run, _to_list(rules), _to_list(exclude_rules), _to_list(ignore_paths),
    )
    # Nested `.agent-audit-kit.yml` files below the root (`config_tree`), outside the
    # ignored paths; their custom rules join the root's. `--machine` reads no project.
    if not machine:
        _policy_scan.walk_tree(policy_run, project_root, config, ignore=parsed_ignore or [],
                               config_path=config_path)
        _nested_custom_rules(policy_run, custom)
    if list_configs:
        tree = policy_run.tree
        click.echo("\n".join(tree.describe() if tree is not None else []))
        return
    suppression_settings = _policy_scan.clamp_suppressions(policy_run, prepared_suppressions)
    severity = SEVERITY_MAP[min_severity]
    verbose_cb = (lambda msg: click.echo(msg, err=True)) if verbose else None

    from agent_audit_kit.pinning import live_pins_compared

    started = _report_time()
    with live_pins_compared() if live is not None else _no_context():
        result = run_scan(
            project_root=project_root,
            include_user_config=include_user_config,
            ignore_paths=parsed_ignore,
            rules=parsed_rules,
            exclude_rules=parsed_excludes,
            verbose_callback=verbose_cb,
            strict_loading=strict_loading,
            max_feed_age_days=max_feed_age,
            time_budget=max_scan_time or None,
            scope="machine" if machine else "project",
            custom_rules=custom.rules,
            org_policy=policy_run.policy,
            drop=_policy_scan.drop_filter(policy_run),
        )

    # Live enumeration (opt-in: starts approved servers, connects to https ones;
    # agent_audit_kit/live/). Its findings are filtered by --rules, --exclude-rules
    # and ignore_paths as scanner findings are, and by the nested configs' too, and
    # appended after --diff.
    live_report = None
    live_found: list[Finding] = []
    if live is not None:
        live_report, live_found = _run_live(
            project_root, live, result.findings, include_user_config=live_user_config, machine=machine,
            rules=parsed_rules or [], exclude_rules=parsed_excludes or [], ignore_paths=parsed_ignore or [],
        )
        nested_drop = _policy_scan.drop_filter(policy_run)
        if nested_drop is not None:
            live_found = [f for f in live_found if not nested_drop(f)]
        _raise_anonymous_no_auth(result, live_report)

    # Diff-aware filtering
    if diff_base:
        from agent_audit_kit.commands import _config_change
        from agent_audit_kit.diff import _changed_paths, filter_to_paths

        changed = _changed_paths(project_root, diff_base)
        # None: git could not list the changed files. Reporting everything is
        # the safe direction, but silently it reads as "these are the findings
        # in your change" when no diff was taken at all.
        if changed is None:
            click.echo(
                f"Warning: --diff {diff_base}: git could not list the changed files "
                "(not a git repository, or the ref does not resolve), so every "
                "finding is reported.",
                err=True,
            )
        else:
            result = filter_to_paths(result, changed)
            accepted = merged["baseline"]
            result.notices.extend(_config_change.notices(
                project_root, diff_base, changed, config=config, config_path=config_path, tree=policy_run.tree,
                from_cli={param for param, source in merged_from.items() if source == "cli"},
                baseline=(project_root if merged["baseline_from_config"] else Path()) / accepted if accepted else None,
                suppressions=not no_suppressions,
            ))

    result.findings.extend(live_found)
    # A rule file the scan could not use: its rules did not run, so the run is INCOMPLETE.
    if custom.refused:
        from agent_audit_kit.custom_rules.evaluate import SCANNER_NAME
        from agent_audit_kit.engine import _refused_file_findings

        result.findings.extend(_refused_file_findings(SCANNER_NAME, custom.refused, project_root))
    # A policy file the capped reader refused: the run is INCOMPLETE, as for any refused file.
    result.findings.extend(_policy_scan.refused_findings(policy_run, project_root))

    # Active secret verification
    if verify_secrets:
        from agent_audit_kit.verification import verify_findings

        result = verify_findings(result, project_root)

    # TLS key-exchange probe (opt-in, network; agent_audit_kit/pq_probe.py says
    # what goes out). Placed and filtered like --verify-secrets and --llm-scan:
    # after --diff, and appended after the --rules, --exclude-rules and
    # ignore_paths filters, so only the formatters' severity floor applies. It
    # has no config-file key, as --verify-secrets and --llm-scan have none:
    # .agent-audit-kit.yml can come with the repository being scanned, and the
    # probe connects to hosts and ports that repository names.
    if probe_tls:
        from agent_audit_kit.pq_probe import probe_project

        probe_report = probe_project(project_root)
        info_hidden = min_severity != "info" and not (owasp_report or compliance)
        for line in probe_report.stderr_lines(verbose=verbose, info_hidden=info_hidden):
            click.echo(line, err=True)
        result.findings.extend(probe_report.findings)

    # LLM semantic analysis (opt-in, provider chosen by --llm). Through 0.6.22 a
    # missing key, a refused request or a dead endpoint all printed nothing
    # unless --verbose and returned no findings, which read as "the model
    # looked and found nothing". The summary line now always prints, and a
    # tool the model did not analyze is an AAK-LLM-002 finding that makes the
    # run INCOMPLETE below.
    if llm_scan:
        from agent_audit_kit.llm_scan import GAP_RULE_ID, run_llm_scan

        try:
            report = run_llm_scan(project_root, model=llm_model,
                                  extra=live_report.tool_texts() if live_report is not None else ())
        except ValueError as e:
            click.echo(f"LLM scan config error: {e}", err=True)
            sys.exit(EXIT_ERROR)
        except Exception as e:  # a bug in the analysis must not pass as a clean run
            from agent_audit_kit.scanners._helpers import make_finding

            click.echo(f"LLM scan failed: {type(e).__name__}: {e}", err=True)
            result.findings.append(make_finding(
                GAP_RULE_ID, "<llm-scan>",
                f"the LLM analysis crashed ({type(e).__name__}: {e}); no tool was analyzed",
            ))
        else:
            result.findings.extend(report.findings)
            if report.tools_found == 0:
                click.echo(
                    f"LLM scan ({report.provider}, {report.model}): found no tool "
                    "metadata to analyze (MCP config tools, *tools*.json, Python or "
                    "TypeScript tool registrations, SKILL.md).",
                    err=True,
                )
            else:
                summary = (
                    f"LLM scan ({report.provider}, {report.model}): "
                    f"{report.analyzed} of {report.tools_found} tool(s) analyzed, "
                    f"{report.flagged} flagged, {report.gaps} not analyzed."
                )
                if report.stopped:
                    summary += f" Stopped early: {report.stopped}."
                others = sorted(m for m in report.served_models if m != report.model)
                if others:
                    summary += f" Served by: {', '.join(others)}."
                click.echo(summary, err=True)

    # Session-transcript ingest. The session-scoped rules only discover
    # *.session.json / .aak/sessions/ inside the project root, which no agent
    # framework writes. --sessions normalises real transcripts (OpenAI Agents
    # SDK traces, LangGraph checkpoints, raw JSONL) into that shape and runs the
    # same rule over them, unchanged.
    if sessions:
        from agent_audit_kit.engine import _OPTIONAL_SCANNERS, _refused_file_findings
        from agent_audit_kit.scanners._helpers import collecting_refusals
        from agent_audit_kit.sessions.adapters import load_transcripts, scan_sessions

        sessions_path = Path(sessions)
        # A transcript nested past `JSON_MAX_NESTING` levels is refused, and
        # reported as a refused file in the project is, so the scan says it is
        # incomplete rather than passing on what it did not read.
        with collecting_refusals() as refused:
            transcripts = load_transcripts(sessions_path)
            if verbose:
                for tpath, fmt, calls in transcripts:
                    click.echo(f"session: {tpath} ({fmt}, {len(calls)} calls)", err=True)
            if not transcripts:
                click.echo(
                    f"Warning: no readable session transcript found at {sessions} "
                    f"(supported: OpenAI Agents SDK traces, LangGraph checkpoint/thread "
                    f"state, JSONL of {{tool, args, ts}}, AAK *.session.json).",
                    err=True,
                )
            else:
                result.findings.extend(scan_sessions(sessions_path, config_root=project_root))
        splice = next(name for module, name, _ in _OPTIONAL_SCANNERS if module == "session_splice")
        result.findings.extend(_refused_file_findings(splice, refused, project_root))

    # RUGPULL / pin-drift detection now lives in the scanners/pin_drift.py
    # scanner and runs as part of run_scan() above.

    # One reader of the source lines findings point at, shared by the
    # suppressions and the formatters, so each file is read once however many
    # findings point at it.
    line_cache = LineCache(project_root)

    # Suppressions, once every finding is in and before scoring and the gate.
    # `--create-baseline` writes its file here, from what is left open.
    _suppress.apply(
        result, project_root, suppression_settings, line_cache,
        narrowed=bool(parsed_rules or parsed_excludes or diff_base),
        verbose=verbose, create_baseline=create_baseline,
    )

    # The advisory tier (`rules/tiers.py`): after the suppressions, so a baseline
    # `--create-baseline` wrote above holds advisory findings too, and before the
    # score and the gate, which then judge only what the report lists.
    _policy_scan.hide(policy_run, result, layered, include=cli_include_advisory, rules=parsed_rules)
    # Severity overrides (the policy's, then the config's), after the advisory tier and
    # before the score and the gate; then the policy's provenance for every report.
    _policy_scan.apply(policy_run, result)

    # Compute score
    if show_score or compliance or owasp_report:
        from agent_audit_kit.scoring import compute_score

        compute_score(result)

    # --- Output ---
    # Every report of this run, the main one and each --extra-report, is written by
    # `output.FORMATTERS` from the same result and context, so they hold the same
    # findings. --owasp-report and --compliance replace the main report only.
    # The exit code is decided here, before any report is written, so SARIF's
    # `exitCode` is the code this process exits with; the exit paths below print
    # why and exit with it.
    exit_code, exit_reason = _exit_decision(
        result, fail_on=fail_on, fail_on_stale_feed=fail_on_stale_feed,
        allow_scanner_failure=allow_scanner_failure, create_baseline=bool(create_baseline),
    )
    writes_sarif = output_format == "sarif" or any(fmt == "sarif" for fmt, _ in extra_reports)
    report_ctx = ReportContext(
        min_severity=severity, project_root=project_root, line_cache=line_cache, fail_on=fail_on,
        fail_on_stale_feed=fail_on_stale_feed, started=started, finished=_report_time(),
        fingerprint_strategy=fingerprint_strategy, include_suppressed=sarif_suppressed == "include",
        show_score=show_score, quiet=quiet, show_suppressed=show_suppressed, fingerprints=verbose,
        group_by=group_by, split_by_config=split_by_config, exit_code=exit_code,
        version_control=_version_control(project_root) if writes_sarif else None,
    )
    if owasp_report:
        from agent_audit_kit.output.owasp_report import format_results as fmt_owasp

        output = fmt_owasp(result)
    elif compliance == "aicm":
        from agent_audit_kit.output.aicm import format_results as fmt_aicm

        output = fmt_aicm(result)
    elif compliance:
        from agent_audit_kit.output.compliance import format_results as fmt_compliance

        output = fmt_compliance(result, compliance)
    else:
        output = render(output_format, result, report_ctx)

    if output_file:
        write_report(output_file, output, project_root)
        if verbose:
            click.echo(f"Report written to {output_file}", err=True)
    else:
        click.echo(output)
    for extra_format, extra_path in extra_reports:
        write_report(extra_path, render(extra_format, result, report_ctx), project_root)
        if verbose:
            click.echo(f"{extra_format} report written to {extra_path}", err=True)
    if airlock_policy_out:
        _write_airlock_policy(Path(airlock_policy_out), result, severity, project_root, verbose=verbose)

    # A stale feed's NOTE or WARNING line is in the console report's footer. Any other
    # report, one written to a file, and --quiet carry none on the terminal (the
    # GitHub Action writes SARIF to a file), so the line goes to stderr there.
    # The no-agent-surface NOTICE takes the same route: the console report prints
    # it in place of the clean line, and every other run prints it on stderr, as
    # a scan that read no agent configuration must not pass for a clean one in
    # CI either. It never changes the exit code.
    stale = stale_feed_warnings(result.data_feeds)
    footer_shown = (output_format == "console" and not (owasp_report or compliance)
                    and not output_file and not quiet)
    if stale and not footer_shown:
        for line in stale:
            click.echo(line, err=True)
    notice = no_agent_surface_notice(result, severity, project_root)
    if notice and not footer_shown:
        click.echo(notice, err=True)
    for line in _suppress.stderr_lines(
        result, footer_shown=footer_shown, output_format=output_format,
        framework_report=bool(owasp_report or compliance), sarif_suppressed=sarif_suppressed,
    ):
        click.echo(line, err=True)
    # The console footer, JSON's `summary.advisoryHidden`, SARIF's run property,
    # compact's notes, JUnit's `aak.advisory_hidden` property, GitLab's scan messages
    # and the HTML summary carry the hidden count, and each names the org policy;
    # a framework report, --quiet and a CSV table, which stays rectangular, do not.
    no_note = owasp_report or compliance or (output_format == "console" and quiet) or output_format == "csv"
    if result.advisory_hidden and no_note:
        click.echo(advisory_hidden_line(result.advisory_hidden), err=True)
    # The org policy in force, which the same reports name and those do not.
    if result.policy and no_note:
        click.echo(policy_line(result.policy), err=True)

    # --- PR-comment markdown: $GITHUB_STEP_SUMMARY + optional explicit path ---
    if step_summary or pr_summary_out:
        from agent_audit_kit.output.pr_summary import render_markdown, write_step_summary

        body = render_markdown(result, project_root=project_root, min_severity=severity)
        if pr_summary_out:
            write_report(pr_summary_out, body, project_root)
            if verbose:
                click.echo(f"pr-summary written to {pr_summary_out}", err=True)
        if step_summary:
            write_step_summary(result, project_root=project_root, min_severity=severity)

    # --- Optional: open GitHub Security Advisories for CRITICAL findings ---
    if advisories_repo:
        from agent_audit_kit.advisories import open_advisories

        adv_results = open_advisories(
            result.findings,
            advisories_repo,
            dry_run=advisories_dry_run,
        )
        if adv_results:
            prefix = "Would open" if advisories_dry_run else "Opened"
            click.echo(f"{prefix} {len(adv_results)} security advisory/ies:", err=True)
            for r in adv_results:
                if r.created or advisories_dry_run:
                    click.echo(f"  {r.rule_id} -> {r.url}", err=True)
                else:
                    click.echo(f"  {r.rule_id} FAILED: {r.error}", err=True)

    # --- Stale-feed exit path (--fail-on-stale-feed) ---
    #
    # After the report is written, so the run still leaves its SARIF, and ahead of
    # the findings checks: the question it answers ("was the scan checked against
    # current data?") comes before how bad the findings are, as #743's does.
    if exit_reason == _STALE_FEED:
        click.echo("", err=True)
        click.echo(
            f"STALE FEED: {len(stale)} feed(s) older than --max-feed-age {max_feed_age} day(s), or of "
            "unknown age; exiting 2 because of --fail-on-stale-feed. Run `agent-audit-kit update`.",
            err=True,
        )
        sys.exit(exit_code)

    # --- Scanner-failure exit path (issue #743) ---
    #
    # Deliberately ahead of --fail-on and independent of it. --fail-on answers
    # "were the findings bad enough to fail?"; this answers "did the scan
    # actually run?", and the second question has to be settled first, because
    # a threshold applied to the findings of a scan that half-happened is a
    # measurement of nothing. The reported shape was exit 0 on a run where four
    # scanners died, no --fail-on set, and every MCP config rule skipped.
    #
    # The opt-out is a flag rather than the default so that the safe state is
    # what you get by not thinking about it.
    #
    # An --llm-scan that could not analyze every tool (AAK-LLM-002) is the same
    # question with the same answer: the run did not cover what it was asked to
    # cover, so it cannot exit as clean.
    failures = result.scanner_failures
    gaps = result.llm_gaps
    live_gaps = result.live_gaps
    if exit_reason == _INCOMPLETE:
        click.echo("", err=True)
        if failures:
            click.echo(
                f"INCOMPLETE: {len(result.failed_scanners)} scanner(s) did not finish every file "
                "(a crash, a refused file or the time budget); the rules they own may be missing findings. "
                "This scan cannot show a clean result.",
                err=True,
            )
            for f in failures:
                click.echo(f"  {f.evidence}", err=True)
        if gaps:
            click.echo(
                "INCOMPLETE: --llm-scan did not analyze every tool, so it cannot "
                "show a clean result for the ones it skipped.",
                err=True,
            )
            for f in gaps:
                click.echo(f"  {f.evidence}", err=True)
        if live_gaps:
            click.echo(
                "INCOMPLETE: --live could not list every server it contacted, so it cannot show a clean "
                "result for them (AAK-LIVE-002).",
                err=True,
            )
            for f in live_gaps:
                click.echo(f"  {f.evidence}", err=True)
        hint = "  Pass --allow-scanner-failure to exit 0 anyway"
        if failures:
            hint += (". A refused file is named with the reason, and a scanner the time budget stopped "
                     "says TimeBudget (--max-scan-time sets the budget); please file a crash at "
                     "https://github.com/sattyamjjain/agent-audit-kit/issues")
        click.echo(hint, err=True)
        sys.exit(exit_code)

    # `--create-baseline` is an adoption command: every open finding was just
    # accepted into the file, so the threshold below has nothing to judge.
    if exit_reason == _BASELINE:
        return

    # --- Fail-on threshold check ---
    #
    # Rules in `rules.gating.NOT_GATING` still report at their severity but do
    # not count toward the threshold until their precision is published; see
    # that module for the promise and the exit criterion. They are listed
    # separately so a build that passes with a HIGH finding says why.
    if fail_on != "none":
        from agent_audit_kit.rules.gating import gates_build, reasons

        threshold_severity = SEVERITY_MAP[fail_on]
        at_threshold = [f for f in result.findings if f.severity >= threshold_severity]
        exceeding = [f for f in at_threshold if gates_build(f.rule_id)]
        held = [f for f in at_threshold if not gates_build(f.rule_id)]
        if held:
            click.echo("", err=True)
            click.echo(
                f"Reported, not gating: {len(held)} finding(s) at or above --fail-on "
                f"{fail_on} come from {reasons({f.rule_id for f in held})}, so they do not fail this build:",
                err=True,
            )
            for f in held:
                click.echo(f"  {_finding_line(f)}", err=True)
        if exceeding:
            click.echo("", err=True)
            click.echo(
                f"FAILED: {len(exceeding)} finding(s) exceed --fail-on {fail_on} threshold:",
                err=True,
            )
            for f in exceeding:
                click.echo(f"  {_finding_line(f)}", err=True)
            if fail_on_default:
                click.echo(DEFAULT_FAIL_ON_LINE, err=True)
        if exit_reason == _FAIL_ON:
            sys.exit(exit_code)


_STALE_FEED, _INCOMPLETE, _BASELINE, _FAIL_ON, _PASSED = "stale-feed", "incomplete", "baseline", "fail-on", "passed"


def _exit_decision(
    result: ScanResult, *, fail_on: str, fail_on_stale_feed: bool, allow_scanner_failure: bool,
    create_baseline: bool,
) -> tuple[int, str]:
    """The code `aak scan` exits with, and why, from the settled result.

    In the order the exit paths take: a stale feed under `--fail-on-stale-feed`
    (2) comes before an incomplete scan (1, unless `--allow-scanner-failure`),
    which comes before `--create-baseline` (0: every open finding was just
    accepted) and the `--fail-on` threshold, where a held rule's finding does not
    count (1). Decided before any report is written, so SARIF's `exitCode` says it.
    """
    if fail_on_stale_feed and stale_feed_warnings(result.data_feeds):
        return EXIT_ERROR, _STALE_FEED
    if (result.scanner_failures or result.llm_gaps or result.live_gaps) and not allow_scanner_failure:
        return EXIT_FINDINGS, _INCOMPLETE
    if create_baseline:
        return EXIT_PASS, _BASELINE
    if fail_on != "none":
        from agent_audit_kit.rules.gating import gates_build

        threshold = SEVERITY_MAP[fail_on]
        if any(f.severity >= threshold and gates_build(f.rule_id) for f in result.findings):
            return EXIT_FINDINGS, _FAIL_ON
    return EXIT_PASS, _PASSED


def _report_time() -> datetime:
    """Now, or `SOURCE_DATE_EPOCH` when it is a whole number of seconds.

    The scan's start and end times go into the SARIF, JUnit, GitLab SAST and HTML
    reports; under `SOURCE_DATE_EPOCH` both are that instant, so a rebuild of one
    commit writes the same bytes. Any other value is ignored, as `aak discover`
    ignores it: a scan does not fail over a build variable.
    """
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        try:
            return datetime.fromtimestamp(int(epoch), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            pass
    return datetime.now(timezone.utc)


def _version_control(project_root: Path) -> dict[str, object] | None:
    """The checkout SARIF names, read from its files (`agent_audit_kit.vcs`)."""
    from agent_audit_kit.vcs import version_control

    return version_control(project_root)


def _check_airlock_target(
    target: str | None, output_file: str | None, extra_reports: tuple[tuple[str, str], ...], *, list_configs: bool,
) -> None:
    """Refuse `--airlock-policy-out` before the scan: an existing file (a starter
    policy is meant to be edited, so it is never overwritten), a path another report
    of the run writes, or a run that scans nothing."""
    if not target:
        return
    if list_configs:
        raise click.UsageError("--list-configs scans nothing, so there is no finding for --airlock-policy-out")
    others = [output_file] if output_file else []
    if any(Path(p).absolute() == Path(target).absolute() for p in [*others, *(p for _, p in extra_reports)]):
        raise click.UsageError(f"--airlock-policy-out names {target}, which another report of this run writes")
    if os.path.lexists(target):
        raise click.UsageError(
            f"{target} exists; --airlock-policy-out writes only a new file, so a policy you edited is never "
            "overwritten. Move it or name another file"
        )


def _write_airlock_policy(
    target: Path, result: ScanResult, severity: Severity, project_root: Path, *, verbose: bool,
) -> None:
    """The starter agent-airlock policy from the findings the reports list
    (`output/airlock_policy.py`), written to a new file."""
    from agent_audit_kit._output_file import OutputRefused, check_output
    from agent_audit_kit.output import airlock_policy
    from agent_audit_kit.output._common import reported

    text = airlock_policy.render(airlock_policy.build(reported(result, severity)), __version__)
    try:
        check_output(target, project_root)  # `write_new` refuses a link, not a directory that leads out
        airlock_policy.write_new(target, text)
    except OutputRefused as exc:
        click.echo(f"Error: cannot write {target}: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    except FileExistsError:
        raise click.UsageError(f"{target} appeared during the scan; it was left as it is") from None
    if verbose:
        click.echo(f"agent-airlock starter policy written to {target}", err=True)


@contextmanager
def _no_context() -> Iterator[None]:
    yield


def _load_custom_rules(
    config: dict, project_root: Path, *, config_path: str | None, cli_entries: tuple[str, ...],
) -> Loaded:
    """The custom rules of this scan (`custom_rules.load_for_scan`), held in
    `rules.lookup` for the reports, with a warning line for an entry naming no file."""
    from agent_audit_kit.custom_rules import load_for_scan

    loaded = load_for_scan(config, project_root, config_path=config_path, cli_entries=cli_entries)
    for line in loaded.warnings:
        click.echo(f"Warning: {line}", err=True)
    lookup.hold(loaded.rules)
    return loaded


def _nested_custom_rules(policy_run: _policy_scan.PolicyRun, custom: Loaded) -> None:
    """Add the nested configs' custom rules to `custom` (`config_tree.load_custom`),
    held in `rules.lookup` with the root's, with a warning line for an entry naming no file."""
    if policy_run.tree is None or not policy_run.tree.sets("custom_rules"):
        return
    from agent_audit_kit.config_tree import load_custom

    before = len(custom.warnings)
    load_custom(policy_run.tree, custom)
    for line in custom.warnings[before:]:
        click.echo(f"Warning: {line}", err=True)
    lookup.hold(custom.rules)


def _run_live(
    project_root: Path,
    live: LiveOptions,
    static: list[Finding],
    *,
    include_user_config: bool,
    machine: bool,
    rules: list[str],
    exclude_rules: list[str],
    ignore_paths: list[str],
) -> tuple[LiveReport, list[Finding]]:
    """`--live`: list the servers, report on stderr, write `--live-out`, and return
    the report and its findings, less those the static scan made, filtered."""
    from agent_audit_kit.live import findings as live_findings
    from agent_audit_kit.live.pins import write_snapshot
    from agent_audit_kit.live.run import run_live
    from agent_audit_kit.models import INCOMPLETE_RULE_IDS
    from agent_audit_kit.pinning import live_pin_count, verify_live_pins

    report = run_live(
        project_root, live, include_user_config=include_user_config,
        surface_scope="machine" if machine else "project",
        echo=lambda line: click.echo(line, err=True),
    )
    for line in report.stderr_lines(live.verbose):
        click.echo(line, err=True)
    if live.out:
        try:
            write_snapshot(report, live.out, project_root)
        except OSError as exc:
            click.echo(f"Error: cannot write {live.out}: {exc.strerror or exc}", err=True)
            sys.exit(EXIT_ERROR)
    found = live_findings.drop_static_duplicates(report.findings, static)
    if not machine and live_pin_count(project_root):
        compared = verify_live_pins(
            project_root, report.tools_by_server(complete=True), report.tools_by_server(complete=False),
        )
        found.extend(compared.findings)
    return report, live_findings.filtered(
        found, rules=rules, exclude_rules=exclude_rules, ignore_paths=ignore_paths, keep=INCOMPLETE_RULE_IDS,
    )


def _raise_anonymous_no_auth(result: ScanResult, report: LiveReport) -> None:
    """AAK-MCP-001 to CRITICAL for each server `--live` listed with no credential sent.

    In place on the static findings, before `--diff`, the suppressions and the
    severity overrides, which then treat it as any CRITICAL finding. The
    composition stand-down runs again on the raised list: in `run_scan` an INFO
    AAK-MCP-001 covered no chain through its server, and a CRITICAL one does,
    as it did when the rule was CRITICAL from the config alone.
    """
    from agent_audit_kit.engine import _drop_covered_composition_findings
    from agent_audit_kit.live import findings as live_findings

    raised_list, raised = live_findings.raise_anonymous_no_auth(result.findings, report.outcomes)
    if not raised:
        return
    result.findings = _drop_covered_composition_findings(raised_list)
    click.echo(
        f"Live: AAK-MCP-001 raised to CRITICAL for {raised} server declaration(s) listed with no credential sent.",
        err=True,
    )


def _finding_line(f: Finding) -> str:
    """One-line summary of a finding for the gate's stderr report."""
    location = f.file_path
    if f.line_number:
        location = f"{f.file_path}:{f.line_number}"
    return f"{f.rule_id} [{f.severity.value.upper()}] {f.title} -> {location}"
