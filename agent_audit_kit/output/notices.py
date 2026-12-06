"""Notices about what a scan read, as distinct from findings about the code.

One so far: a scan that read no agent surface and reports nothing. Its plain "No
findings" read as an all-clear for agent configuration it never saw (an empty
directory, a checkout holding only source code, a project whose agents are
configured per user), so the reports say so instead: the console in place of the
clean line, stderr wherever the console report is not on the terminal, a SARIF
`warning` notification and the PR summary. JSON carries the count
(`summary.agentSurfaceFiles`) and SARIF the same in the run's property bag, so a
consumer can tell the two clean runs apart without parsing text.

A notice is never a `Finding`: it gates nothing, and the exit code does not
change. Failing would turn every CI run on a repository without agent files red,
and the notice already removes the false all-clear.
"""

from __future__ import annotations

from pathlib import Path

from agent_audit_kit.models import ScanResult, Severity

__all__ = ["NO_AGENT_SURFACE_NOTICE_ID", "no_agent_surface_notice"]

#: The SARIF notification descriptor id. It is not a rule id: nothing registers it
#: in `rules.builtin.RULES`, and its prefix is none of those `output.coverage_map`
#: reserves for a surface.
NO_AGENT_SURFACE_NOTICE_ID = "AAK-NOTICE-NO-AGENT-SURFACE"


def no_agent_surface_notice(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    project_root: Path | str | None = None,
) -> str | None:
    """The one-line notice for a scan that judged no agent configuration, or None.

    It applies when the scanners read no agent surface outside `ignore_paths`
    (`ScanResult.agent_surface_files` is 0) and nothing is reported at or above
    ``min_severity``, which is when a report would otherwise read as an all-clear.
    A run that reports a finding, or a scanner failure (reported at any floor),
    already says something other than "clean", so it gets no notice.

    Args:
        result: The completed scan result.
        min_severity: The report's floor, as the formatters apply it.
        project_root: The scanned directory, named in the text when given.

    Returns:
        The notice text, starting with ``NOTICE:``, or None when it does not apply.
    """
    if result.agent_surface_files or result.findings_at_or_above(min_severity):
        return None
    where = str(project_root) if project_root is not None else "the scanned directory"
    scanned = result.files_scanned
    if scanned == 0:
        others = "no file was scanned"
    elif scanned == 1:
        others = "1 other file was scanned"
    else:
        others = f"{scanned} other files were scanned"
    return (
        f"NOTICE: no agent configuration was found in {where} (MCP client config, hook "
        f"settings, skill, plugin manifest or agent instruction file); {others}. If your "
        "agents are configured per user, run `aak discover` or `aak scan --include-user-config`."
    )
