"""The suppression steps of `aak scan`, kept out of `_run_scan`'s body.

`prepare` validates the suppression config and loads the baseline before the
scan runs, so a malformed waiver or a missing baseline exits 2 at once rather
than after a long scan. `apply` runs after every finding is in (the scan,
`--llm-scan`, `--probe-tls`, `--sessions`) and before scoring, and writes
`--create-baseline`'s file. `stderr_lines` says on stderr what a report not on
the terminal cannot show.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.notices import suppression_notice_line
from agent_audit_kit.sarif.fingerprints import LineCache
from agent_audit_kit.suppression import SuppressionSettings, apply_suppressions, load_suppression_settings
from agent_audit_kit.suppression.baseline import write_baseline

__all__ = ["apply", "prepare", "stderr_lines"]


def prepare(
    config: dict[str, Any],
    project_root: Path,
    merged: dict[str, Any],
    *,
    config_path: str | None,
    create_baseline: str | None,
    no_suppressions: bool,
) -> SuppressionSettings:
    """Validate the suppression keys and load the baseline in use.

    Raises:
        ValueError: `--create-baseline` with `--diff` or `--baseline` (a
            baseline must describe the whole project), or a malformed
            suppression config or baseline.
    """
    baseline, from_config = merged["baseline"], merged["baseline_from_config"]
    if create_baseline:
        if merged["diff_base"] or (baseline and not from_config):
            raise ValueError(
                "--create-baseline records every finding in the project, so it cannot be combined "
                "with --diff or --baseline"
            )
        # The config's own baseline is not applied while a new one is written.
        baseline = None
    return load_suppression_settings(
        config,
        project_root,
        baseline_path=baseline,
        baseline_from_config=from_config,
        no_suppressions=no_suppressions,
        config_name=str(config_path) if config_path else ".agent-audit-kit.yml",
    )


def apply(
    result: ScanResult,
    project_root: Path,
    settings: SuppressionSettings,
    line_cache: LineCache,
    *,
    narrowed: bool,
    verbose: bool,
    create_baseline: str | None,
) -> None:
    """Suppress, then write `--create-baseline`'s file from what is left open."""
    stale = apply_suppressions(result, project_root, settings, line_cache=line_cache, narrowed=narrowed)
    if verbose:
        for (rule_id, file_path, fingerprint), count in stale:
            click.echo(f"baseline entry with nothing to match: {rule_id} {file_path} {fingerprint[:16]} x{count}", err=True)
    if create_baseline:
        written, kept = write_baseline(result, project_root, Path(create_baseline), line_cache=line_cache)
        kept_note = f" ({kept} reason{'' if kept == 1 else 's'} kept from the earlier file)" if kept else ""
        click.echo(
            f"baseline: {written} findings written to {create_baseline}{kept_note}; add "
            f'"baseline: {create_baseline}" to .agent-audit-kit.yml or pass --baseline {create_baseline}',
            err=True,
        )


def stderr_lines(
    result: ScanResult,
    *,
    footer_shown: bool,
    output_format: str,
    framework_report: bool,
    sarif_suppressed: str,
) -> list[str]:
    """What stderr says about suppressions for this run.

    The notices, when the console footer that prints them is not on the
    terminal; a line when an OWASP, compliance or AICM report leaves suppressed
    findings out; and, inside GitHub Actions, a line when a SARIF report keeps
    suppressed results, which code scanning shows as open alerts.
    """
    lines = [] if footer_shown else [suppression_notice_line(n) for n in result.notices]
    if framework_report and result.suppressed:
        lines.append(
            f"{len(result.suppressed)} suppressed finding(s) are left out of this report; "
            "--no-suppressions includes them."
        )
    sarif_kept = output_format == "sarif" and sarif_suppressed == "include" and not framework_report
    if sarif_kept and result.suppressed and os.environ.get("GITHUB_ACTIONS") == "true":
        lines.append(
            f"{len(result.suppressed)} suppressed results are in the SARIF with suppressions[]; GitHub code "
            "scanning ignores that property and will show them as open alerts. Pass --sarif-suppressed omit, "
            "or dismiss them with advanced-security/dismiss-alerts."
        )
    return lines

