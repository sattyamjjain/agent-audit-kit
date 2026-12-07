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

from agent_audit_kit.models import Notice, ScanResult, Severity

__all__ = [
    "NO_AGENT_SURFACE_NOTICE_ID",
    "advisory_hidden_line",
    "analysis_notes",
    "SUPPRESSION_NOTICE_ID",
    "no_agent_surface_notice",
    "policy_line",
    "suppressed_by_kind",
    "suppressed_summary",
    "suppression_notice_line",
]

#: The SARIF notification descriptor id. It is not a rule id: nothing registers it
#: in `rules.builtin.RULES`, and its prefix is none of those `output.coverage_map`
#: reserves for a surface.
NO_AGENT_SURFACE_NOTICE_ID = "AAK-NOTICE-NO-AGENT-SURFACE"

#: The SARIF descriptor id of a suppression notice (`models.Notice`): a malformed
#: `aak-ignore` comment, an expired or unused waiver, stale baseline entries. Like
#: the one above, not a rule id.
SUPPRESSION_NOTICE_ID = "AAK-NOTICE-SUPPRESSION"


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
    if result.scope == "machine":
        return (
            "NOTICE: no agent configuration was found for this user or machine-wide in the places "
            "`aak discover --list-surfaces` lists; nothing was judged. Project configs are read by "
            "`aak scan PATH`."
        )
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


def suppression_notice_line(notice: Notice) -> str:
    """One suppression notice as a line: `WARNING: ...` or `NOTE: ...`, with
    the place it is about when it has one."""
    where = ""
    if notice.path:
        where = f" ({notice.path}:{notice.line})" if notice.line else f" ({notice.path})"
    return f"{notice.level.upper()}: {notice.message}{where}"


def suppressed_by_kind(result: ScanResult) -> dict[str, int]:
    """How many findings each mechanism suppressed: inline, waiver, baseline."""
    by_kind = {"inline": 0, "waiver": 0, "baseline": 0}
    for finding in result.suppressed:
        if finding.suppression is not None:
            by_kind[finding.suppression.kind] = by_kind.get(finding.suppression.kind, 0) + 1
    return by_kind


def suppressed_summary(result: ScanResult) -> str:
    """`12 (inline 3, waiver 2, baseline 7)`, or '' when nothing is suppressed."""
    if not result.suppressed:
        return ""
    parts = ", ".join(f"{kind} {count}" for kind, count in suppressed_by_kind(result).items() if count)
    return f"{len(result.suppressed)} ({parts})"


def policy_line(policy: dict[str, str] | None) -> str:
    """What the console and compact reports say about the org policy in force
    (`ScanResult.policy`), or '' without one."""
    if not policy:
        return ""
    return (
        f"Org policy {policy['name']} (sha256 {policy['sha256'][:8]}, from {policy['source']}): "
        f"{policy['clamps']} setting(s) held to its floor, {policy['overrides']} severity override(s) applied"
    )


def advisory_hidden_line(count: int) -> str:
    """What every report says when `aak scan` hid `count` advisory-tier findings
    (`rules.tiers`), or '' when it hid none."""
    if not count:
        return ""
    noun = "finding" if count == 1 else "findings"
    return (
        f"{count} advisory {noun} hidden (posture checks that fire on nearly every config): "
        "--include-advisory shows them"
    )


#: What a report calls each language `ScanResult.analysis` names.
_LANGUAGE_NAMES = {
    "typescript": "TypeScript or JavaScript", "java": "Java", "kotlin": "Kotlin", "csharp": "C#",
    "go": "Go", "rust": "Rust", "ruby": "Ruby", "php": "PHP",
}


def analysis_notes(analysis: dict[str, dict[str, str]]) -> list[str]:
    """A line per language whose tool handlers were pattern-matched, or not read
    at all (a language with no pattern arm), because the data-flow grammar is
    not installed; nothing when data flow ran or no file of that language holds
    a tool registration."""
    lines = []
    for lang, row in sorted(analysis.items()):
        candidates = int(row.get("candidateFiles", "0") or 0)
        status = row.get("status")
        if status not in ("pattern-fallback", "not-analysed") or not candidates:
            continue
        held = "file holds a tool registration; its" if candidates == 1 else "files hold tool registrations; their"
        did = (
            "matched sink patterns instead of tracing data flow" if status == "pattern-fallback"
            else "were not traced, and no pattern arm reads them"
        )
        lines.append(
            f"NOTE: {candidates} {_LANGUAGE_NAMES.get(lang, lang)} {held} "
            f"AAK-TAINT-* checks {did}. "
            'Install "agent-audit-kit[taint]" to trace it.'
        )
    return lines
