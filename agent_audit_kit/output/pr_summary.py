"""PR-comment + GITHUB_STEP_SUMMARY renderer.

Emits a Markdown table:

    | Rule | Severity | File:Line | Suggestion |

The same renderer is used for two surfaces:
1. `$GITHUB_STEP_SUMMARY` — visible on every Action run.
2. A sticky PR comment created via `peter-evans/create-or-update-comment`
   in the action's composite / docker entrypoint. The comment carries a
   hidden HTML marker so re-runs update-in-place instead of spamming.
"""

from __future__ import annotations

from pathlib import Path

from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.output.notices import advisory_hidden_line, no_agent_surface_notice, suppressed_by_kind
from agent_audit_kit.rules.gating import gates_build, reasons


PR_COMMENT_MARKER = "<!-- agent-audit-kit:pr-summary -->"


_SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def _severity_rank(sev: Severity) -> int:
    return {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }[sev]


def render_markdown(
    result: ScanResult,
    max_rows: int = 50,
    *,
    project_root: Path | str | None = None,
    min_severity: Severity = Severity.LOW,
) -> str:
    """Return the full Markdown payload (header + summary table + table).

    Caller writes this to `$GITHUB_STEP_SUMMARY` (append) and also posts
    as a PR comment when `comment-on-pr=true`.

    The table lists every finding whatever the report's floor; ``min_severity``
    only decides, as it does for the console and SARIF, whether the scan reads
    as clean, which is when a scan that read no agent configuration gets the
    no-agent-surface notice (`output.notices`) instead of the all-clear, with
    ``project_root`` named in it.
    """
    total = len(result.findings)
    notice = no_agent_surface_notice(result, min_severity, project_root)
    suppressed = _suppressed_line(result)
    advisory = advisory_hidden_line(result.advisory_hidden)
    # A paragraph of its own under the heading, when advisory findings were hidden.
    hidden = f"_{advisory}_\n\n" if advisory else ""
    loosened = _loosened_lines(result)
    # Above the result it bears on, whatever that is.
    hidden = "".join(f"{line}\n\n" for line in loosened) + hidden
    if total == 0 and suppressed:
        return (
            f"{PR_COMMENT_MARKER}\n"
            "## AgentAuditKit — no unsuppressed findings ✅\n\n"
            f"{suppressed}\n\n"
            f"{hidden}"
            f"Scanner evaluated **{result.rules_evaluated}** rules across "
            f"**{result.files_scanned}** files in "
            f"**{result.scan_duration_ms:.0f} ms**.\n"
        )
    if total == 0:
        if notice:
            return (
                f"{PR_COMMENT_MARKER}\n"
                "## AgentAuditKit — no agent configuration found\n\n"
                f"{notice}\n\n"
                f"{hidden}"
                f"Scanner evaluated **{result.rules_evaluated}** rules across "
                f"**{result.files_scanned}** files in "
                f"**{result.scan_duration_ms:.0f} ms**.\n"
            )
        return (
            f"{PR_COMMENT_MARKER}\n"
            "## AgentAuditKit — no security findings ✅\n\n"
            f"{hidden}"
            f"Scanner evaluated **{result.rules_evaluated}** rules across "
            f"**{result.files_scanned}** files in "
            f"**{result.scan_duration_ms:.0f} ms**.\n"
        )

    counts = {
        "CRITICAL": result.critical_count,
        "HIGH": result.high_count,
        "MEDIUM": result.medium_count,
        "LOW": result.low_count,
        "INFO": result.info_count,
    }
    summary_line = "  ".join(
        f"{sev}={n}" for sev, n in counts.items() if n > 0
    ) or "no-findings"

    sorted_findings = sorted(
        result.findings,
        key=lambda f: (_severity_rank(f.severity), f.rule_id, f.file_path, f.line_number or 0),
    )
    rows = sorted_findings[:max_rows]

    lines: list[str] = [
        PR_COMMENT_MARKER,
        f"## AgentAuditKit — {total} finding{'s' if total != 1 else ''}",
        "",
        f"**Summary:** {summary_line}",
        f"**Rules evaluated:** {result.rules_evaluated}  "
        f"**Files scanned:** {result.files_scanned}  "
        f"**Duration:** {result.scan_duration_ms:.0f} ms",
    ]
    if result.grade and result.score is not None:
        lines.append(f"**Score:** {result.score}/100 ({result.grade})")
    for line in loosened:
        lines += ["", line]
    if suppressed:
        lines += ["", suppressed]
    if advisory:
        lines += ["", f"_{advisory}_"]
    if notice:
        # Every finding sits below the report's floor, and the scan read no agent
        # configuration.
        lines += ["", notice]
    lines += [
        "",
        "| Rule | Severity | Location | Suggestion |",
        "| --- | --- | --- | --- |",
    ]
    for f in rows:
        location = f.file_path + (f":{f.line_number}" if f.line_number else "")
        emoji = _SEVERITY_EMOJI.get(f.severity, "")
        suggestion = (f.remediation or f.title).replace("|", r"\|").splitlines()[0][:120]
        lines.append(
            f"| `{f.rule_id}` | {emoji} {f.severity.value.upper()} | `{location}` | {suggestion} |"
        )
    if total > max_rows:
        lines.append("")
        lines.append(
            f"_Table truncated to {max_rows} of {total} findings. "
            "Full SARIF is uploaded to the Security tab._"
        )
    held = sorted({f.rule_id for f in result.findings if not gates_build(f.rule_id)})
    if held:
        lines.append("")
        lines.append(
            "_Reported, not gating: "
            + ", ".join(f"`{rid}`" for rid in held)
            + " are "
            + reasons(set(held))
            + ", and do not fail a build until it is._"
        )
    return "\n".join(lines) + "\n"


def _loosened_lines(result: ScanResult) -> list[str]:
    """The change under review loosens the scan's own config (`commands._config_change`),
    which the pull request it judges should say. The message holds no text from the
    repository but plain names, whose `*` and `_` are escaped here outside code spans."""
    lines = []
    for notice in result.notices:
        if notice.kind == "config-loosened":
            parts = notice.message.split("`")
            parts[::2] = [part.replace("*", r"\*").replace("_", r"\_") for part in parts[::2]]
            lines.append("**Warning:** " + "`".join(parts))
    return lines


def _suppressed_line(result: ScanResult) -> str:
    """`_12 suppressed (inline 3, waiver 2, baseline 7); expired waivers: 1_`,
    or '' when nothing is suppressed and no waiver expired."""
    expired = sum(
        1 for f in result.findings if f.suppression is not None and f.suppression.status == "rejected"
    )
    if not result.suppressed and not expired:
        return ""
    parts = ", ".join(f"{kind} {count}" for kind, count in suppressed_by_kind(result).items() if count)
    text = f"{len(result.suppressed)} suppressed" + (f" ({parts})" if parts else "")
    return f"_{text}; expired waivers: {expired}_"


def write_step_summary(
    result: ScanResult,
    target: "str | None" = None,
    *,
    project_root: Path | str | None = None,
    min_severity: Severity = Severity.LOW,
) -> bool:
    """Append the summary to $GITHUB_STEP_SUMMARY (no-op outside Actions).

    `target` overrides the env lookup — primarily for tests. `project_root` and
    `min_severity` are passed to `render_markdown`.
    Returns True if anything was written.
    """
    import os

    path = target or os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return False
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(render_markdown(result, project_root=project_root, min_severity=min_severity))
        fh.write("\n")
    return True
