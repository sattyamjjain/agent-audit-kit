"""The surface table reproduces what `discovery` and the Phase 0 surface patterns said before it.

`discovery.AGENT_CONFIGS`, `USER_AGENT_CONFIGS`, `MCP_SERVER_CONFIGS` and
`NOT_YET_SCANNED` were hand-written lists until `surfaces.CLIENTS` existed; now they
are derived from it. The literals below are those lists as they stood when the
table landed. Every scanner that reads "the MCP configs" or a client's paths takes
them from these names, so while the derived values equal the literals, no scanner
reads a file it did not read before. A later change that adds a path to `discover`
or to the root server maps edits a literal here on purpose, in the same commit.

The corpus checks compare before and after on the fixture trees: `discover` on every
directory of `tests/fixtures` and `examples` with the literal lists and with the
derived ones, and the Phase 0 surface patterns (copied below as they were) with
today's on every path in those trees.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from agent_audit_kit import discovery, surfaces
from agent_audit_kit.scanners import agent_trust_surface
from agent_audit_kit.scanners._helpers import kept_dirs

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_ROOTS = (REPO_ROOT / "tests" / "fixtures", REPO_ROOT / "examples")

AGENT_CONFIGS = {
    "Claude Code": [".mcp.json", ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md"],
    "Claude Desktop": ["claude_desktop_config.json"],
    # Each client's project hook files, once the hook dialect reader reads them (feat/hook-dialects).
    "Cursor": [".cursor/mcp.json", ".cursorrules", ".cursor/hooks.json"],
    "VS Code Copilot": [
        ".vscode/mcp.json", ".github/copilot-instructions.md", ".vscode/tasks.json", ".vscode/launch.json",
        ".github/mcp.json", ".github/hooks/*.json", ".github/copilot/settings.json",
        ".github/copilot/settings.local.json",
    ],
    "Windsurf": [".windsurf/mcp.json", ".windsurfrules", ".windsurf/hooks.json"],
    "Amazon Q": [".amazonq/mcp.json"],
    "Gemini CLI": [".gemini/settings.json"],
    "Goose": [".config/goose/config.yaml", ".goose/config.yaml", ".goose/config.json"],
    "Continue": [".continue/config.json"],
    # Roo Code's and Kiro's rule folders, listed by the files in them once the scoped
    # instruction reader reads them (feat/scoped-instructions).
    "Roo Code": [".roo/mcp.json", ".roo/rules/**/*", ".roorules"],
    "Kiro": [".kiro/settings/mcp.json", ".kiro/steering/**/*.md", ".kiro/hooks/*.json", ".kiro/hooks/*.kiro.hook",
             ".kiro/agents/*.json"],
    "ZCode": ["zcode.json", ".zcode/config.json"],
    # Codex, once its config reader and the MCP readers read `.codex/config.toml` (feat/codex-config).
    "OpenAI Codex": [".codex/config.toml", ".codex/hooks.json"],
    # The six clients the MCP dialect reader added (feat/mcp-dialects), Devin's hook files with them.
    "Devin Desktop": [
        ".devin/mcp_config.json", ".devin/mcp_config.local.json", ".devin/hooks.v1.json", ".devin/config.json",
        ".devin/config.local.json",
    ],
    # Cline, whose only project files AAK reads are its hook scripts (feat/hook-dialects).
    "Cline": [".clinerules/hooks/*"],
    "Kilo Code": [".kilocode/rules/**/*.md", ".kilo/rules/**/*.md"],
    "Zed": [".zed/settings.json"],
    "OpenCode": ["opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"],
    "Amp": [".amp/settings.json", ".amp/settings.jsonc"],
    "JetBrains Junie": [".junie/mcp/mcp.json"],
    "Factory": [".factory/mcp.json"],
    # Four of the five clients whose only project files AAK reads are their rule files
    # (feat/scoped-instructions); Kilo Code, the fifth, sits after Cline.
    "Trae": [".trae/rules/**/*.md"],
    "Augment": [".augment/rules/**/*.md", ".augment/rules/**/*.mdc", ".augment-guidelines"],
    "Warp": ["WARP.md"],
    "JetBrains AI Assistant": [".aiassistant/rules/*.md"],
}
USER_AGENT_CONFIGS = {
    "Claude Code (user)": ["~/.claude.json", "~/.claude/settings.json"],
    "Gemini CLI (user)": ["~/.gemini/settings.json"],
    "Goose (user)": ["~/.config/goose/config.yaml"],
    "Continue (user)": ["~/.continue/config.json"],
}
MCP_SERVER_CONFIGS = (
    ".mcp.json",
    "claude_desktop_config.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".github/mcp.json",
    ".windsurf/mcp.json",
    ".amazonq/mcp.json",
    ".gemini/settings.json",
    ".continue/config.json",
    ".roo/mcp.json",
    ".kiro/settings/mcp.json",
    ".junie/mcp/mcp.json",
    ".factory/mcp.json",
    "mcp.json",
)
NOT_YET_SCANNED = (".goose/config.json",)
SCANNED_WHEN_A_FILE: frozenset[str] = frozenset()
HOOK_CONFIGS = {
    "Claude Code": {".claude/settings.json": "claude-settings", ".claude/settings.local.json": "claude-settings"},
    "Cursor": {".cursor/hooks.json": "cursor-hooks"},
    "VS Code Copilot": {
        ".github/hooks/*.json": "copilot-hooks", ".github/copilot/settings.json": "copilot-settings",
        ".github/copilot/settings.local.json": "copilot-settings",
    },
    "Windsurf": {".windsurf/hooks.json": "windsurf-hooks"},
    "Gemini CLI": {".gemini/settings.json": "gemini-settings"},
    "Kiro": {".kiro/hooks/*.json": "kiro-hooks", ".kiro/hooks/*.kiro.hook": "kiro-hook-legacy"},
    "OpenAI Codex": {".codex/config.toml": "codex-toml", ".codex/hooks.json": "codex-hooks-json"},
    "Devin Desktop": {
        ".devin/hooks.v1.json": "devin-hooks-v1", ".devin/config.json": "devin-config",
        ".devin/config.local.json": "devin-config",
    },
    "Cline": {".clinerules/hooks/*": "cline-hook-script"},
}
GOOSE_YAML_CONFIGS = (".config/goose/config.yaml", ".goose/config.yaml")
HEADLESS_MCP_CONFIGS = (".mcp.json", ".cursor/mcp.json")

#: The Phase 0 seed's `(family, pattern)` rows, as they were.
OLD_PATTERNS = tuple(re.compile(p) for p in (
    r"(^|/)[^/]*mcp[^/]*\.(json|jsonc|ya?ml)$",
    r"(^|/)claude_desktop_config\.json$",
    r"(^|/)\.gemini/settings\.json$",
    r"(^|/)\.continue/config\.(json|ya?ml)$",
    r"(^|/)zcode\.json$",
    r"(^|/)\.zcode/config\.json$",
    r"(^|/)\.codex/config\.toml$",
    r"(^|/)\.claude\.json$",
    r"(^|/)\.config/goose/config\.ya?ml$",
    r"(^|/)[^/]*server[-_]card\.json$",
    r"(^|/)\.well-known/mcp/[^/]+\.json$",
    r"(^|/)\.claude/settings(\.local)?\.json$",
    r"(^|/)hooks/hooks\.json$",
    r"(^|/)\.claude/hooks/[^/]+$",
    r"(^|/)managed-settings\.json$",
    r"(^|/)SKILL\.md$",
    r"(^|/)\.claude-plugin/",
    r"(^|/)marketplace\.json$",
    r"(^|/)(AGENTS|AGENT|CLAUDE|GEMINI)(\.local|\.override)?\.md$",
    r"(^|/)\.claude/CLAUDE\.md$",
    r"(^|/)\.(cursorrules|windsurfrules|roorules|clinerules)$",
    r"(^|/)\.github/copilot-instructions\.md$",
    r"(^|/)\.claude/(commands|agents)/.+\.md$",
    r"(^|/)\.claude/routines/.+\.(json|ya?ml)$",
    r"(^|/)\.well-known/agent(-card)?\.json$",
    r"(^|/)agent-card\.json$",
    r"(^|/)\.vscode/(tasks|launch)\.json$",
))

#: The Phase 0 seed's sample paths, every one still a sample of some kind.
OLD_SAMPLES = (
    "mcp-servers.jsonc", "config/mcp.yaml", "claude_desktop_config.json", ".gemini/settings.json",
    ".continue/config.json", ".continue/config.yaml", "zcode.json", ".zcode/config.json", ".codex/config.toml",
    ".claude.json", ".config/goose/config.yaml", ".well-known/mcp/server-card.json", "server_card.json",
    ".claude/settings.json", ".claude/settings.local.json", "plugins/audit/hooks/hooks.json",
    ".claude/hooks/guard.sh", "managed-settings.json", "skills/x/SKILL.md", ".claude/skills/review/SKILL.md",
    ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md",
    "AGENTS.override.md", "GEMINI.md", ".claude/CLAUDE.md", ".cursorrules", ".windsurfrules",
    ".github/copilot-instructions.md", ".claude/commands/fmt.md", ".claude/commands/team/review.md",
    ".claude/agents/reader.md", ".claude/routines/nightly.yml", ".well-known/agent.json",
    ".well-known/agent-card.json", "agent-card.json", ".vscode/tasks.json", ".vscode/launch.json",
)


def test_the_derived_constants_equal_the_lists_they_replaced() -> None:
    assert discovery.AGENT_CONFIGS == AGENT_CONFIGS
    assert list(discovery.AGENT_CONFIGS) == list(AGENT_CONFIGS)
    assert discovery.USER_AGENT_CONFIGS == USER_AGENT_CONFIGS
    assert list(discovery.USER_AGENT_CONFIGS) == list(USER_AGENT_CONFIGS)
    assert discovery.MCP_SERVER_CONFIGS == MCP_SERVER_CONFIGS
    assert tuple(discovery.NOT_YET_SCANNED) == NOT_YET_SCANNED
    assert discovery._SCANNED_WHEN_A_FILE == SCANNED_WHEN_A_FILE
    assert discovery._HOOK_CONFIGS == HOOK_CONFIGS
    assert discovery.GOOSE_YAML_CONFIGS == GOOSE_YAML_CONFIGS


def test_a_scanner_constant_derived_from_them_is_unchanged() -> None:
    assert agent_trust_surface._HEADLESS_MCP_CONFIGS == HEADLESS_MCP_CONFIGS


def test_the_platform_count_is_the_one_written_here() -> None:
    """`check_counts.py` counts `len(discovery.AGENT_CONFIGS)` as the platform count."""
    assert len(discovery.AGENT_CONFIGS) == len(AGENT_CONFIGS) == 25


def _corpus_dirs() -> list[Path]:
    out: list[Path] = []
    for corpus in CORPUS_ROOTS:
        for dirpath, dirnames, _ in os.walk(corpus):
            dirnames[:] = sorted(dirnames)
            out.append(Path(dirpath))
    return out


def _project_agents(root: Path) -> list[tuple[str, list[str], list[str], int, int]]:
    return [
        (a.name, a.config_files, a.not_scanned_files, a.mcp_server_count, a.hook_count)
        for a in discovery.discover_agents(project_root=root)
        if not a.name.endswith(" (user)")
    ]


def test_discover_finds_the_same_on_every_fixture_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    dirs = _corpus_dirs()
    assert len(dirs) > 1000
    after = {d: _project_agents(d) for d in dirs}
    monkeypatch.setattr(discovery, "AGENT_CONFIGS", AGENT_CONFIGS)
    monkeypatch.setattr(discovery, "NOT_YET_SCANNED", dict.fromkeys(NOT_YET_SCANNED, ""))
    monkeypatch.setattr(discovery, "_SCANNED_WHEN_A_FILE", SCANNED_WHEN_A_FILE)
    monkeypatch.setattr(discovery, "_HOOK_CONFIGS", HOOK_CONFIGS)
    before = {d: _project_agents(d) for d in dirs}
    assert after == before
    # The corpus exercises discover: hundreds of directories hold a client file.
    assert sum(bool(agents) for agents in after.values()) > 300


def test_discover_finds_the_same_home_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The home lookup went from `Path.expanduser` to the table's anchors."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for paths in USER_AGENT_CONFIGS.values():
        for path in paths:
            target = Path(path).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("{}")
    found = {a.name: a.config_files for a in discovery.discover_agents()}
    assert found == {
        name: [str(Path(p).expanduser()) for p in paths] for name, paths in USER_AGENT_CONFIGS.items()
    }


def _corpus_paths() -> set[str]:
    """Every file below the corpus roots, relative to each directory above it there."""
    out: set[str] = set()
    for corpus in CORPUS_ROOTS:
        for dirpath, dirnames, filenames in os.walk(corpus):
            dirnames[:] = kept_dirs(dirpath, dirnames, corpus, frozenset())
            parts = Path(dirpath).relative_to(corpus).parts
            for name in filenames:
                for i in range(len(parts) + 1):
                    out.add("/".join((*parts[i:], name)))
    return out


def test_the_surface_patterns_accept_what_the_seed_accepted_on_the_corpus() -> None:
    paths = _corpus_paths()
    assert len(paths) > 5000

    def old(path: str) -> bool:
        return any(p.search(path) for p in OLD_PATTERNS)

    changed = sorted(p for p in paths if old(p) != surfaces.is_agent_surface(p))
    # Since the table landed, the MCP dialect reader made each other client's MCP
    # config a surface (Zed's, OpenCode's, Amp's, VS Code's settings, MCPB and
    # Registry manifests), the hook dialect reader each other client's hook file, the
    # permission dialect reader Cursor's `permissions.json` and `cli.json`, the
    # memory rows a memory bank, and the scoped instruction rows each client's rule,
    # command and agent files: those paths are added, and nothing the seed accepted
    # is lost.
    assert [p for p in changed if not (surfaces.is_agent_surface(p) and _read_dialect_row(p))] == []
    assert sum(map(old, paths)) > 500


_DIALECT_ROWS = tuple(
    surfaces._any_depth(s.pattern) for s in surfaces.rows(scope="project")
    if s.readers and (
        s.dialect in surfaces.MCP_SERVER_DIALECTS or s.kind in ("hooks", "memory") or "agent_permissions" in s.readers
        or s.family == surfaces.SCOPED_INSTRUCTIONS
    )
)


def _read_dialect_row(path: str) -> bool:
    return any(regex.search(path) for regex in _DIALECT_ROWS)


def test_every_seed_sample_is_still_a_sample() -> None:
    samples = {path for paths in surfaces.SAMPLE_PATHS.values() for path in paths}
    assert set(OLD_SAMPLES) <= samples
    assert all(surfaces.is_agent_surface(path) for path in OLD_SAMPLES)
