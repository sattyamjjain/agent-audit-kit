"""Report formatters, one module each, and `FORMATTERS`, the table `aak scan --format` reads.

`FORMATTERS` maps each `--format` value to a function that writes a
`ScanResult` in that format, given the run's `ReportContext`. `aak scan` renders
its main report and every `--extra-report` through it, so each file a run writes
shows the same findings. Each entry imports its module when called: this
package is imported by the config-key registry and the hooks, which must stay
quick to load. `commands/_config_keys.SCAN_FORMATS` is this table's keys.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_audit_kit.models import ScanResult, Severity
    from agent_audit_kit.sarif.fingerprints import LineCache

__all__ = ["FORMATTERS", "ReportContext", "render"]


@dataclass(frozen=True)
class ReportContext:
    """What a run decided that its reports need besides the findings.

    Attributes:
        min_severity: The `--severity` floor.
        project_root: The scanned directory, where a finding's line is read for
            its fingerprint; the HTML report shows only its last part.
        line_cache: The run's source-line reader, shared by every report so a
            file is read once.
        fail_on: The `--fail-on` threshold the gate applies (`none` never fails).
        fail_on_stale_feed: `--fail-on-stale-feed` is on.
        started: When the scan started (UTC), for JUnit's `timestamp`, GitLab's
            `start_time` and the HTML header.
        finished: When it finished (UTC), for GitLab's `end_time`.
        fingerprint_strategy: SARIF's `--fingerprint-strategy`.
        include_suppressed: SARIF keeps suppressed findings (`--sarif-suppressed`).
        show_score, quiet, show_suppressed, fingerprints, group_by: the console
            report's switches (`--score`, `--quiet`, `--show-suppressed`,
            `--verbose`, `--group-by`).
        split_by_config: SARIF's `--split-by-config`: a run per nested config.
        exit_code: The code the command exits with, decided before any report is
            written, for SARIF's `exitCode`; None where the report is not a
            process's own (`aak evidence create` writes it inside a bundle).
        version_control: The checkout the scan read (`vcs.version_control`), for
            SARIF's `versionControlProvenance`.
    """

    min_severity: Severity
    project_root: Path | None = None
    line_cache: LineCache | None = None
    fail_on: str = "none"
    fail_on_stale_feed: bool = False
    started: datetime | None = None
    finished: datetime | None = None
    fingerprint_strategy: str = "auto"
    include_suppressed: bool = True
    show_score: bool = False
    quiet: bool = False
    show_suppressed: bool = False
    fingerprints: bool = False
    group_by: str = "auto"
    split_by_config: bool = False
    exit_code: int | None = None
    version_control: dict[str, Any] | None = None


def _console(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import console

    return console.format_results(
        result, ctx.min_severity, show_score=ctx.show_score, quiet=ctx.quiet, project_root=ctx.project_root,
        show_suppressed=ctx.show_suppressed, fingerprints=ctx.fingerprints, line_cache=ctx.line_cache,
        group_by=ctx.group_by,
    )


def _json(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import json_report

    return json_report.format_results(
        result, ctx.min_severity, project_root=ctx.project_root, line_cache=ctx.line_cache,
    )


def _sarif(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import sarif

    return sarif.format_results(
        result, ctx.min_severity, project_root=ctx.project_root, fingerprint_strategy=ctx.fingerprint_strategy,
        line_cache=ctx.line_cache, include_suppressed=ctx.include_suppressed, split_by_config=ctx.split_by_config,
        started=ctx.started, finished=ctx.finished, exit_code=ctx.exit_code, version_control=ctx.version_control,
    )


def _compact(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import compact

    return compact.format_results(result, ctx.min_severity)


def _junit(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import junit

    return junit.format_results(
        result, ctx.min_severity, fail_on=ctx.fail_on, started=ctx.started,
        fail_on_stale_feed=ctx.fail_on_stale_feed,
    )


def _gitlab_sast(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import gitlab_sast

    return gitlab_sast.format_results(
        result, ctx.min_severity, project_root=ctx.project_root, start=ctx.started, end=ctx.finished,
        line_cache=ctx.line_cache,
    )


def _csv(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import csv_report

    return csv_report.format_results(
        result, ctx.min_severity, project_root=ctx.project_root, line_cache=ctx.line_cache,
    )


def _html(result: ScanResult, ctx: ReportContext) -> str:
    from agent_audit_kit.output import html_report

    return html_report.format_results(
        result, ctx.min_severity, project_root=ctx.project_root, started=ctx.started, fail_on=ctx.fail_on,
    )


#: Every `aak scan --format` value, in the order `--help` lists them, and its writer.
FORMATTERS: dict[str, Callable[[ScanResult, ReportContext], str]] = {
    "console": _console,
    "json": _json,
    "json-v1": _json,
    "sarif": _sarif,
    "compact": _compact,
    "junit": _junit,
    "gitlab-sast": _gitlab_sast,
    "csv": _csv,
    "html": _html,
}


def render(output_format: str, result: ScanResult, ctx: ReportContext) -> str:
    """`result` written as `output_format`.

    Raises:
        ValueError: `output_format` is not a `FORMATTERS` key (a config file's
            `format` is not checked against the choices before the scan).
    """
    writer = FORMATTERS.get(output_format)
    if writer is None:
        raise ValueError(f"unknown report format {output_format!r}; expected one of {', '.join(FORMATTERS)}")
    return writer(result, ctx)
