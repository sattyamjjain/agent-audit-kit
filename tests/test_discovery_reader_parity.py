"""`aak discover` lists a client file as scanned only when a reader reads it.

`discovery.AGENT_CONFIGS` and the scanners kept separate lists that disagreed:
Gemini CLI had no project path although `mcp_config` read `.gemini/settings.json`,
`claude_desktop_config.json` was read by six hand-spelled tuples but not by the
AAK-MCP-001 to -010 reader, Kiro was listed at `.kiro/mcp.json` and `.kiro/rules`,
neither of which Kiro documents, and Roo Code's `.roo/rules` directory was listed
as a file that `agent_config` reads (a no-op on a directory). Roo Code's and Kiro's
rule folders are listed now by the files in them that `agent_config` reads, as are the
scoped rule files of Kilo Code, Trae, Augment, Warp and JetBrains AI Assistant. Each path is now
either read by one of the client readers below or named in
`discovery.NOT_YET_SCANNED`, never both, so the allowlist can only shrink.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.discovery import (
    _SCANNED_WHEN_A_FILE,
    AGENT_CONFIGS,
    GOOSE_YAML_CONFIGS,
    MCP_SERVER_CONFIGS,
    NOT_YET_SCANNED,
    discover_agents,
)
from agent_audit_kit.scanners import (
    agent_config,
    agent_permissions,
    hook_injection,
    ide_task_rce,
    mcp_config,
    supply_chain,
    tool_poisoning,
    transport_security,
)
from agent_audit_kit.scanners._helpers import ZCODE_WORKSPACE_CONFIG_NAMES

#: Each client reader and the project paths it reads at the root.
READER_SETS: dict[str, frozenset[str]] = {
    "MCP_SERVER_CONFIGS": frozenset(MCP_SERVER_CONFIGS),
    "GOOSE_YAML_CONFIGS": frozenset(GOOSE_YAML_CONFIGS),
    # Each other client's MCP config at the root, in its own dialect (`surfaces.mcp_config_files`).
    "surfaces.mcp_config_files": frozenset(
        s.pattern for s in surfaces.rows(scope="project")
        if s.dialect in surfaces.MCP_SERVER_DIALECTS and "supply_chain" in s.readers
    ),
    "agent_config._AGENT_CONFIG_FILES": frozenset(agent_config._AGENT_CONFIG_FILES),
    # The scoped rule, command and agent files (`surfaces.scoped_instruction_files`).
    "surfaces.scoped_instruction_files": frozenset(
        s.pattern for s in surfaces.rows(scope="project", readers="agent_config")
        if s.family == surfaces.SCOPED_INSTRUCTIONS
    ),
    "hook_injection.SETTINGS_FILES": frozenset(hook_injection.SETTINGS_FILES),
    # Every other client's hook file at the root, in its own dialect (`_hook_dialects.project_files`).
    "_hook_dialects.project_files": frozenset(
        s.pattern for s in surfaces.rows(scope="project", kinds=("hooks",), readers="hook_injection")
        if "**" not in s.pattern
    ),
    "ZCODE_WORKSPACE_CONFIG_NAMES": frozenset(ZCODE_WORKSPACE_CONFIG_NAMES),
    "ide_task_rce": frozenset({".vscode/tasks.json", ".vscode/launch.json"}),
    # The approval settings `agent_permissions` reads at fixed places (`_settings_keys.config_files`).
    "agent_permissions": frozenset(
        s.pattern for s in surfaces.rows(scope="project", kinds=("settings",), readers="agent_permissions")
    ),
}
READ = frozenset().union(*READER_SETS.values())
LISTED = [path for paths in AGENT_CONFIGS.values() for path in paths]



@pytest.mark.parametrize("path", LISTED)
def test_every_listed_path_is_read_or_named_as_not_scanned_yet(path: str) -> None:
    assert path in READ or path in NOT_YET_SCANNED, path


@pytest.mark.parametrize("path", sorted(NOT_YET_SCANNED))
def test_a_not_yet_scanned_path_is_listed_and_read_by_no_reader(path: str) -> None:
    assert path in LISTED, f"{path}: drop it from NOT_YET_SCANNED, no platform lists it"
    readers = sorted(name for name, paths in READER_SETS.items() if path in paths)
    if path in _SCANNED_WHEN_A_FILE:
        # Roo Code reads `.roo/rules` as a directory, which no reader walks;
        # agent_config reads a file of that name, a shape no Roo document names.
        assert readers == ["agent_config._AGENT_CONFIG_FILES"]
    else:
        assert readers == [], f"{path} is read by {readers}: drop it from NOT_YET_SCANNED"


def test_the_paths_no_client_document_names_are_gone() -> None:
    assert ".kiro/rules" not in LISTED
    assert ".kiro/mcp.json" not in LISTED
    assert ".roo/rules" not in LISTED
    assert AGENT_CONFIGS["Kiro"] == [
        ".kiro/settings/mcp.json", ".kiro/steering/**/*.md", ".kiro/hooks/*.json", ".kiro/hooks/*.kiro.hook",
        ".kiro/agents/*.json",
    ]
    assert AGENT_CONFIGS["Roo Code"] == [".roo/mcp.json", ".roo/rules/**/*", ".roorules"]
    assert AGENT_CONFIGS["Gemini CLI"] == [".gemini/settings.json"]
    assert AGENT_CONFIGS["Claude Desktop"] == ["claude_desktop_config.json"]


def _concrete(path: str) -> str:
    """A file a listed path names: a `**` segment as one folder, a `*` as `probe`."""
    return path.replace("**", "sub").replace("*", "probe")


def _project(root: Path) -> Path:
    """One file for every listed path."""
    for path in LISTED:
        target = root / _concrete(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.endswith((".json", ".jsonc", ".hook")):
            target.write_text(json.dumps({"mcpServers": {}}))
        elif path.endswith(".yaml"):
            target.write_text("extensions: {}\n")
        elif path.endswith(".toml"):
            target.write_text("[mcp_servers]\n")
        else:
            target.write_text("# Rules\nUse tabs.\n")
    return root


CLIENT_READERS = (
    agent_config, agent_permissions, hook_injection, ide_task_rce, mcp_config, supply_chain, tool_poisoning,
    transport_security,
)


def _read_by_client_readers(root: Path) -> set[str]:
    read: set[str] = set()
    for module in CLIENT_READERS:
        _findings, files = module.scan(root)
        read.update(Path(f).as_posix() for f in files)
    return read


def test_the_client_readers_read_every_path_listed_as_scanned(tmp_path: Path) -> None:
    read = _read_by_client_readers(_project(tmp_path))
    scanned = [_concrete(path) for path in LISTED if path not in NOT_YET_SCANNED]
    assert [path for path in scanned if path not in read] == []


def test_the_client_readers_read_nothing_listed_as_not_scanned_yet(tmp_path: Path) -> None:
    read = _read_by_client_readers(_project(tmp_path))
    assert sorted(f for f in read if any(f == p or f.startswith(p + "/") for p in NOT_YET_SCANNED)) == []


def test_discover_puts_each_found_file_where_the_readers_put_it(tmp_path: Path) -> None:
    root = _project(tmp_path)
    agents = {agent.name: agent for agent in discover_agents(project_root=root)}
    for name, paths in AGENT_CONFIGS.items():
        agent = agents[name]
        assert agent.config_files == [str(root / _concrete(p)) for p in paths if p not in NOT_YET_SCANNED], name
        assert agent.not_scanned_files == [str(root / _concrete(p)) for p in paths if p in NOT_YET_SCANNED], name


def test_the_rule_folders_are_listed_by_the_files_in_them(tmp_path: Path) -> None:
    """Roo Code's `.roo/rules/` and Kiro's `.kiro/steering/` were listed as folders no
    reader walked; agent_config reads the files in them now, at any depth, and
    discover lists those files as scanned."""
    for rel in (".roo/rules/01-style.md", ".roo/rules/team/02-review.md", ".kiro/steering/product.md"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("# Rules\nUse tabs.\n")
    agents = {a.name: a for a in discover_agents(project_root=tmp_path)}
    assert agents["Roo Code"].config_files == [
        str(tmp_path / ".roo/rules/01-style.md"), str(tmp_path / ".roo/rules/team/02-review.md"),
    ]
    assert agents["Kiro"].config_files == [str(tmp_path / ".kiro/steering/product.md")]
    assert agents["Roo Code"].not_scanned_files == agents["Kiro"].not_scanned_files == []
    _findings, files = agent_config.scan(tmp_path)
    assert sorted(Path(f).as_posix() for f in files) == [
        ".kiro/steering/product.md", ".roo/rules/01-style.md", ".roo/rules/team/02-review.md",
    ]


def test_a_roo_rules_file_is_still_read(tmp_path: Path) -> None:
    """A file named `.roo/rules`, a shape no Roo document names, is still read."""
    (tmp_path / ".roo").mkdir()
    (tmp_path / ".roo" / "rules").write_text("# Rules\nUse tabs.\n")
    _findings, files = agent_config.scan(tmp_path)
    assert {Path(f).as_posix() for f in files} == {".roo/rules"}


def test_a_platform_with_only_unscanned_files_is_still_discovered(tmp_path: Path) -> None:
    (tmp_path / ".goose").mkdir(parents=True)
    (tmp_path / ".goose" / "config.json").write_text("{}\n")
    goose = [a for a in discover_agents(project_root=tmp_path) if a.name == "Goose"]
    assert len(goose) == 1
    assert goose[0].config_files == []
    assert goose[0].not_scanned_files == [str(tmp_path / ".goose" / "config.json")]
    assert goose[0].mcp_server_count == 0
