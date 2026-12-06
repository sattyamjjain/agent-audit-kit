"""`agent_audit_kit.surfaces` names agent surfaces by family, and only those.

Each family's sample paths must match that family's patterns and no other family's,
so a pattern written too wide (an `mcp` substring that claims a skill, say) fails
here rather than miscounting surfaces wherever the table is read.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.discovery import MCP_SERVER_CONFIGS


def _families(path: str) -> set[str]:
    return {family for family, pattern in surfaces.AGENT_SURFACE_PATTERNS if pattern.search(path)}


SAMPLES = [(family, path) for family, paths in surfaces.SAMPLE_PATHS.items() for path in paths]


def test_every_family_has_patterns_and_at_least_two_samples() -> None:
    families = {family for family, _ in surfaces.AGENT_SURFACE_PATTERNS}
    assert families == set(surfaces.SAMPLE_PATHS)
    assert all(len(paths) >= 2 for paths in surfaces.SAMPLE_PATHS.values())


@pytest.mark.parametrize(("family", "path"), SAMPLES)
def test_a_sample_matches_its_own_family_and_only_that_family(family: str, path: str) -> None:
    assert _families(path) == {family}
    assert surfaces.is_agent_surface(path)


@pytest.mark.parametrize(("family", "path"), SAMPLES)
def test_a_sample_below_the_root_still_matches(family: str, path: str) -> None:
    assert _families(f"packages/app/{path}") == {family}


@pytest.mark.parametrize("path", MCP_SERVER_CONFIGS)
def test_every_mcp_config_location_a_scanner_reads_is_an_mcp_config_surface(path: str) -> None:
    """`SAMPLE_PATHS` does not copy the client locations; this holds the table to them."""
    assert _families(path) == {"mcp-config"}


@pytest.mark.parametrize(
    "path",
    [
        "src/app.py",
        "README.md",
        "package.json",
        "pyproject.toml",
        "Dockerfile",
        ".github/workflows/ci.yml",
        "docs/mcp/overview.md",  # `mcp` in a directory name, not the file's
        "notes/CLAUDE.md.bak",
        "skill.md",
    ],
)
def test_files_that_are_not_agent_surfaces(path: str) -> None:
    assert not surfaces.is_agent_surface(path)


def test_count_agent_surfaces_counts_each_surface_once() -> None:
    paths = [".mcp.json", ".mcp.json", "CLAUDE.md", "src/app.py", "README.md", ".claude/settings.json"]
    assert surfaces.count_agent_surfaces(paths) == 3
    assert surfaces.count_agent_surfaces(iter(paths)) == 3
    assert surfaces.count_agent_surfaces([]) == 0


def test_a_path_with_a_backslash_separator_matches_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """A scan on Windows reports paths with `\\`; the patterns are written with `/`."""
    monkeypatch.setattr(surfaces, "os", SimpleNamespace(sep="\\"))
    assert surfaces.is_agent_surface(".cursor\\mcp.json")
    assert surfaces.count_agent_surfaces([".cursor/mcp.json", ".cursor\\mcp.json"]) == 1


def test_a_backslash_is_part_of_a_name_where_the_separator_is_a_slash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(surfaces, "os", SimpleNamespace(sep="/"))
    assert not surfaces.is_agent_surface(".claude\\settings.json")
