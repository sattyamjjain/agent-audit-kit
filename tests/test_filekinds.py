"""`filekinds.classify`: what kind of file a path names, for the one-file fast path.

The agent rows come from `surfaces.CLIENTS` through `surfaces.FILEKIND_OF`, so these
tests hold the two vocabularies together: a project path the table says a scanner
reads is an agent surface to `surfaces.is_agent_surface` exactly when `classify`
gives it an agent kind, and a row no scanner reads is recognised but not read.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from agent_audit_kit import filekinds, surfaces
from agent_audit_kit.filekinds import AGENT_SURFACE_KINDS, KINDS, classify, classify_absolute

CASES: list[tuple[str, str]] = [
    # MCP server maps, at the root and below it.
    (".mcp.json", "mcp-config"),
    ("mcp.json", "mcp-config"),
    (".cursor/mcp.json", "mcp-config"),
    ("sub/.cursor/mcp.json", "mcp-config"),
    (".vscode/mcp.json", "mcp-config"),
    (".kiro/settings/mcp.json", "mcp-config"),
    ("config/team-mcp.json", "mcp-config"),
    ("claude_desktop_config.json", "mcp-config"),
    ("opencode.json", "mcp-config"),
    (".zed/settings.json", "mcp-config"),
    ("config/mcp.yaml", "mcp-config"),
    ("x/.continue/config.yaml", "mcp-config"),
    (".claude.json", "mcp-config"),
    # Settings: one file controlling settings and hooks is settings.
    (".claude/settings.json", "agent-settings"),
    (".claude/settings.local.json", "agent-settings"),
    (".gemini/settings.json", "agent-settings"),
    (".vscode/settings.json", "agent-settings"),
    ("managed-settings.json", "agent-settings"),
    # Codex TOML is a kind of its own.
    (".codex/config.toml", "codex-config"),
    # Hooks.
    ("hooks/hooks.json", "hooks"),
    ("plugins/audit/hooks/hooks.json", "hooks"),
    (".claude/hooks/guard.sh", "hooks"),
    (".cursor/hooks.json", "hooks"),
    # Skills and instructions.
    ("SKILL.md", "skill"),
    ("skills/x/SKILL.md", "skill"),
    (".claude/skills/review/SKILL.md", "skill"),
    ("CLAUDE.md", "instruction"),
    ("AGENTS.md", "instruction"),
    ("GEMINI.md", "instruction"),
    (".cursorrules", "instruction"),
    (".claude/commands/fmt.md", "instruction"),
    (".claude/agents/team/writer.md", "instruction"),
    (".claude/rules/a/b.md", "instruction"),
    (".github/copilot-instructions.md", "instruction"),
    # Plugins, marketplaces, cards, tasks.
    (".claude-plugin/plugin.json", "plugin-manifest"),
    ("gemini-extension.json", "plugin-manifest"),
    (".claude-plugin/marketplace.json", "marketplace"),
    (".well-known/agent.json", "agent-card"),
    ("agent-card.json", "agent-card"),
    (".well-known/mcp/server-card.json", "server-card"),
    ("server.json", "server-card"),
    (".vscode/tasks.json", "ide-task"),
    (".vscode/launch.json", "ide-task"),
    (".vscode/extensions.json", "editor-extensions"),
    # AAK's own files.
    (".agent-audit-kit.yml", "aak-config"),
    (".agent-audit-kit/tool-pins.json", "aak-config"),
    # Generic files no client owns.
    ("package.json", "package-manifest"),
    ("pyproject.toml", "package-manifest"),
    ("requirements.txt", "package-manifest"),
    ("dev-requirements.txt", "package-manifest"),
    ("go.mod", "package-manifest"),
    ("gradle/libs.versions.toml", "package-manifest"),
    (".nvmrc", "package-manifest"),
    ("package-lock.json", "lockfile"),
    ("uv.lock", "lockfile"),
    ("Cargo.lock", "lockfile"),
    ("gradle/dependency-locks/compileClasspath.lockfile", "lockfile"),
    ("lib/site-packages/litellm-1.0.dist-info/METADATA", "lockfile"),
    ("Gemfile.lock", "lockfile"),
    ("composer.lock", "lockfile"),
    ("Package.resolved", "lockfile"),
    ("Gemfile", "package-manifest"),
    ("composer.json", "package-manifest"),
    ("src/App.csproj", "package-manifest"),
    ("src/Tool.kt", "source-jvm"),
    ("src/Tool.cs", "source-other"),
    (".github/workflows/ci.yml", "ci-workflow"),
    (".gitlab-ci.yml", "ci-workflow"),
    ("Dockerfile", "container"),
    ("Dockerfile.prod", "container"),
    ("docker-compose.yml", "container"),
    ("openapi.yaml", "openapi"),
    (".env", "env-file"),
    (".env.local", "env-file"),
    ("certs/ca.pem", "certificate"),
    ("nginx.conf", "server-config"),
    ("conf.d/default.conf.template", "server-config"),
    ("sshd_config", "server-config"),
    ("src/app.py", "source-python"),
    ("web/app.ts", "source-js"),
    ("ui/Icon.vue", "source-js"),
    ("src/main.rs", "source-rust"),
    ("cmd/main.go", "source-go"),
    ("App.java", "source-jvm"),
    ("scripts/run.sh", "source-other"),
    ("db/init.sql", "source-other"),
    ("k8s/deployment.yaml", "config-file"),
    ("data/tools.json", "config-file"),
    # Not a file AAK reads.
    ("README.md", "other"),
    ("docs/guide.md", "other"),
    ("src/settings.txt", "other"),
    ("LICENSE", "other"),
    ("image.png", "other"),
]


@pytest.mark.parametrize("path,kind", CASES, ids=[p for p, _ in CASES])
def test_classify(path: str, kind: str) -> None:
    assert classify(path).kind == kind


def test_every_kind_is_in_the_vocabulary() -> None:
    assert {kind for _, kind in CASES} <= set(KINDS)
    assert AGENT_SURFACE_KINDS < set(KINDS)
    assert set(surfaces.FILEKIND_OF.values()) <= set(KINDS)
    assert {kind for _glob, kind in filekinds.GENERIC_ROWS} <= set(KINDS)


def test_every_surface_row_maps_to_a_file_kind() -> None:
    for surface in surfaces.rows():
        assert surfaces.filekind_of(surface) in KINDS, surface


def test_a_client_path_names_its_client_and_glob() -> None:
    kind = classify(".cursor/mcp.json")
    assert (kind.client, kind.pattern, kind.source) == ("Cursor", ".cursor/mcp.json", "client")
    assert "mcp_config" in kind.readers
    generic = classify("package.json")
    assert (generic.client, generic.source, generic.readers) == (None, "generic", ())


def test_a_client_path_below_the_root_is_recognised_and_not_read() -> None:
    """`trust_boundary` reads `.claude/settings.json` at the root only."""
    assert classify(".claude/settings.json").readers
    below = classify("sub/.claude/settings.json")
    assert below.kind == "agent-settings" and below.readers == ()


def test_a_row_no_scanner_reads_says_why() -> None:
    kind = classify(".cursor-plugin/plugin.json")
    assert kind.kind == "plugin-manifest" and kind.readers == ()
    assert kind.unread and kind.unread[0].startswith("Cursor: not read yet")
    assert classify(".cursor/hooks.json").readers, "Cursor's hook file is read since the hook-dialect readers"


def _probe(pattern: str) -> str:
    return pattern.replace("**/", "").replace("**", "d").replace("*", "probe")


def _read_project_samples() -> list[str]:
    paths = [_probe(s.pattern) for s in surfaces.rows(scope="project") if s.readers and s.dialect != "rules-dir"]
    paths += [p for samples in surfaces.SAMPLE_PATHS.values() for p in samples]
    return sorted(set(paths))


@pytest.mark.parametrize("path", _read_project_samples())
def test_an_agent_surface_is_an_agent_kind_and_nothing_else_is(path: str) -> None:
    """One vocabulary: `is_agent_surface` (what the pre-commit hook and the
    no-agent-surface notice count) agrees with `classify` on every project path a
    scanner reads and every sample path."""
    assert surfaces.is_agent_surface(path) == (classify(path).kind in AGENT_SURFACE_KINDS), classify(path)


def _unread_project_samples() -> list[str]:
    return sorted({
        _probe(s.pattern) for s in surfaces.rows(scope="project")
        if not s.readers and s.dialect != "rules-dir"
    })


@pytest.mark.parametrize("path", _unread_project_samples())
def test_a_path_no_scanner_reads_is_recognised_but_not_read_at_the_root(path: str) -> None:
    kind = classify(path)
    assert kind.kind in AGENT_SURFACE_KINDS, kind
    if not surfaces.is_agent_surface(path):
        assert kind.readers == (), kind


def test_windows_separators_are_read_where_the_separator_is_a_backslash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(filekinds.os, "sep", "\\")
    assert classify(".claude\\settings.json").kind == "agent-settings"
    assert filekinds.normalise(".\\a\\\\b.py") == "a/b.py"


def test_a_backslash_is_a_name_character_where_the_separator_is_a_slash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(filekinds.os, "sep", "/")
    # One JSON file named `.claude\settings.json`, not Claude Code's settings.
    assert classify(".claude\\settings.json").kind == "config-file"


def test_dot_segments_and_doubled_slashes_are_dropped() -> None:
    assert classify("./.claude//settings.json").kind == "agent-settings"


def test_a_segment_longer_than_any_file_system_allows_is_other() -> None:
    assert classify("x" * (filekinds.MAX_SEGMENT + 1) + ".py").kind == "other"
    assert classify("x" * filekinds.MAX_SEGMENT + ".py").kind == "other"
    assert classify("x" * (filekinds.MAX_SEGMENT - 3) + ".py").kind == "source-python"


@pytest.mark.parametrize("body,count", [
    ("a/", 100_000), (".claude/rules/", 50_000), (".github/", 100_000), ("mcp" * 80 + "/", 5_000),
])
def test_a_deep_path_classifies_in_linear_time(body: str, count: int) -> None:
    """A path of `count` segments, each matched against every row's head, once."""
    path = body * count + "x.instructions.md"
    started = time.process_time()
    classify(path)
    assert time.process_time() - started < 0.5


def test_roots_the_path_needs_a_directory_in_the_glob() -> None:
    assert filekinds.roots_the_path(".claude/settings.json")
    assert filekinds.roots_the_path(".github/workflows/ci.yml")
    assert not filekinds.roots_the_path("src/app.py")
    assert not filekinds.roots_the_path("skills/x/SKILL.md")


# ---- Files in the user's home ----------------------------------------------------------

HOME = Path("/home/u")

TWINS = [
    ("/home/u/.claude/settings.json", ".claude/settings.json", "agent-settings"),
    ("/home/u/.cursor/mcp.json", ".cursor/mcp.json", "mcp-config"),
    ("/home/u/.cursor/hooks.json", ".cursor/hooks.json", "hooks"),
    ("/home/u/.codex/config.toml", ".codex/config.toml", "codex-config"),
    ("/home/u/.codex/hooks.json", ".codex/hooks.json", "hooks"),
    ("/home/u/.gemini/settings.json", ".gemini/settings.json", "agent-settings"),
    ("/home/u/.kiro/settings/mcp.json", ".kiro/settings/mcp.json", "mcp-config"),
]


@pytest.mark.skipif(surfaces.current_os() == "win32", reason="POSIX home paths")
@pytest.mark.parametrize("path,twin,kind", TWINS, ids=[t for _, t, _ in TWINS])
def test_a_user_file_is_checked_as_its_project_twin(path: str, twin: str, kind: str) -> None:
    located = classify_absolute(Path(path), HOME, env={})
    assert located is not None
    rel, found = located
    assert (rel, found.twin, found.kind, found.scope) == (twin, twin, kind, "user")


@pytest.mark.skipif(surfaces.current_os() == "win32", reason="POSIX home paths")
def test_codex_home_moves_the_codex_twin() -> None:
    located = classify_absolute(Path("/opt/codex/config.toml"), HOME, env={"CODEX_HOME": "/opt/codex"})
    assert located is not None and located[0] == ".codex/config.toml"


@pytest.mark.skipif(surfaces.current_os() == "win32", reason="POSIX home paths")
def test_a_user_file_with_no_project_format_has_no_twin() -> None:
    located = classify_absolute(Path("/home/u/.claude.json"), HOME, env={})
    assert located is not None
    rel, kind = located
    assert rel == "" and kind.twin is None and kind.kind == "mcp-config" and kind.scope == "user"


def test_a_file_no_user_row_names_is_none() -> None:
    assert classify_absolute(HOME / "notes" / "x.json", HOME, env={}) is None
