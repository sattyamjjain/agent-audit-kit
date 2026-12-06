"""Which project files are agent surfaces: files an agent client loads as its own.

An agent surface is a file that configures an agent or speaks to one: an MCP server
map, a hook settings file, a skill or plugin manifest, an instruction file, an A2A
agent card or an IDE task file. A README, a lockfile or a source file is not one,
even where a scanner reads it.

This is the Phase 0 seed of the per-client surface table: one regex per known path,
grouped by family, and nothing about which client loads a file or on which OS. It is
pure data and two pure functions, with no file I/O, so a caller decides which paths
to ask about. Patterns for files no scanner reads yet are harmless here: the
no-agent-surface notice counts only the files a scanner read, so a pattern that no
scanner's file matches adds nothing to that count.

`SAMPLE_PATHS` holds concrete paths for each family. Tests use them to check that
the pre-commit hook selects every agent surface and that each family's patterns
claim only their own samples.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

__all__ = [
    "AGENT_SURFACE_PATTERNS",
    "SAMPLE_PATHS",
    "count_agent_surfaces",
    "is_agent_surface",
]


def _family(name: str, *patterns: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
    return tuple((name, re.compile(pattern)) for pattern in patterns)


#: `(family, pattern)` rows, each pattern searched in a project-relative POSIX path.
#: `(^|/)` anchors a name at the root or below any directory, so `.cursor/mcp.json`
#: and `packages/app/.cursor/mcp.json` both match.
AGENT_SURFACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *_family(
        "mcp-config",
        r"(^|/)[^/]*mcp[^/]*\.(json|jsonc|ya?ml)$",
        r"(^|/)claude_desktop_config\.json$",
        r"(^|/)\.gemini/settings\.json$",
        r"(^|/)\.continue/config\.(json|ya?ml)$",
        r"(^|/)zcode\.json$",
        r"(^|/)\.zcode/config\.json$",
        r"(^|/)\.codex/config\.toml$",
        # Claude Code's user config, read under `--include-user-config`; Goose's
        # config; MCP server cards (SEP-1649), which `mcp_server_card` reads.
        r"(^|/)\.claude\.json$",
        r"(^|/)\.config/goose/config\.ya?ml$",
        r"(^|/)[^/]*server[-_]card\.json$",
        r"(^|/)\.well-known/mcp/[^/]+\.json$",
    ),
    *_family(
        "hooks",
        r"(^|/)\.claude/settings(\.local)?\.json$",
        r"(^|/)hooks/hooks\.json$",
        # Hook scripts (`hook_rce`) and Claude Code's managed settings.
        r"(^|/)\.claude/hooks/[^/]+$",
        r"(^|/)managed-settings\.json$",
    ),
    *_family(
        "skill-or-plugin",
        r"(^|/)SKILL\.md$",
        r"(^|/)\.claude-plugin/",
        r"(^|/)marketplace\.json$",
    ),
    *_family(
        "instructions",
        r"(^|/)(AGENTS|AGENT|CLAUDE|GEMINI)(\.local|\.override)?\.md$",
        r"(^|/)\.claude/CLAUDE\.md$",
        r"(^|/)\.(cursorrules|windsurfrules|roorules|clinerules)$",
        r"(^|/)\.github/copilot-instructions\.md$",
        # Claude Code's slash commands and subagents (`agent_gates`) and routines.
        r"(^|/)\.claude/(commands|agents)/.+\.md$",
        r"(^|/)\.claude/routines/.+\.(json|ya?ml)$",
    ),
    *_family(
        "a2a",
        r"(^|/)\.well-known/agent(-card)?\.json$",
        r"(^|/)agent-card\.json$",
    ),
    *_family(
        "ide-tasks",
        r"(^|/)\.vscode/(tasks|launch)\.json$",
    ),
)

#: Concrete project-relative paths for each family, each matched by its own
#: family's patterns and no other family's. The per-client MCP config locations
#: (`.cursor/`, `.vscode/`, `.windsurf/`, ...) are not copied here: they are spelt
#: once, in `discovery.MCP_SERVER_CONFIGS`, and tests check each against this table.
SAMPLE_PATHS: dict[str, tuple[str, ...]] = {
    "mcp-config": (
        "mcp-servers.jsonc",
        "config/mcp.yaml",
        "claude_desktop_config.json",
        ".gemini/settings.json",
        ".continue/config.json",
        ".continue/config.yaml",
        "zcode.json",
        ".zcode/config.json",
        ".codex/config.toml",
        ".claude.json",
        ".config/goose/config.yaml",
        ".well-known/mcp/server-card.json",
        "server_card.json",
    ),
    "hooks": (
        ".claude/settings.json",
        ".claude/settings.local.json",
        "plugins/audit/hooks/hooks.json",
        ".claude/hooks/guard.sh",
        "managed-settings.json",
    ),
    "skill-or-plugin": (
        "skills/x/SKILL.md",
        ".claude/skills/review/SKILL.md",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
    ),
    "instructions": (
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "AGENTS.override.md",
        "GEMINI.md",
        ".claude/CLAUDE.md",
        ".cursorrules",
        ".windsurfrules",
        ".github/copilot-instructions.md",
        ".claude/commands/fmt.md",
        ".claude/commands/team/review.md",
        ".claude/agents/reader.md",
        ".claude/routines/nightly.yml",
    ),
    "a2a": (
        ".well-known/agent.json",
        ".well-known/agent-card.json",
        "agent-card.json",
    ),
    "ide-tasks": (
        ".vscode/tasks.json",
        ".vscode/launch.json",
    ),
}


def _posix(path: str) -> str:
    """``path`` with the platform's separator written as `/`, which the patterns use."""
    return path.replace(os.sep, "/") if os.sep != "/" else path


def is_agent_surface(path: str) -> bool:
    """Whether the project-relative ``path`` names an agent surface.

    Args:
        path: A path relative to the project root, with `/` or the platform's separator.

    Returns:
        True when any pattern in `AGENT_SURFACE_PATTERNS` matches it.
    """
    posix = _posix(path)
    return any(pattern.search(posix) for _, pattern in AGENT_SURFACE_PATTERNS)


def count_agent_surfaces(paths: Iterable[str]) -> int:
    """How many distinct agent surfaces ``paths`` names.

    Args:
        paths: Project-relative paths, such as the files a scan read. A path given
            twice, or once with each separator, counts once.

    Returns:
        The number of distinct paths `is_agent_surface` accepts.
    """
    return len({_posix(path) for path in paths if is_agent_surface(path)})
