"""The Agent Skills and the auditor agent `aak integrate` installs, read from this install.

Their source is the plugin's own tree in the repository: the skills in
`integrations/plugin/skills/`, Claude Code's agent in `hosts/claude/agents/` and
Copilot's in `com.github.copilot/agents/` below it. The wheel carries copies at
`agent_audit_kit/integrate/skills/` and `agent_audit_kit/integrate/agents/<host>/`
(`[tool.hatch.build.targets.wheel.force-include]` in pyproject.toml, and the Docker
build context keeps those folders for it); a source checkout reads the tree itself.

Each skill pins the release it runs (`uvx agent-audit-kit==X.Y.Z`, `aak-version`),
which `scripts/sync_repo_metadata.py` sets to the release at each cut, so a skill
from this install pins this install's version. `--pin` moves those pins to the
version the MCP entry and the hooks run, so all three run one release.

The agent is the plugin's, with what only holds inside the plugin reworded
(`agent_file`): the tool names Claude Code gives a plugin's server, and the
sentence saying the server ships in the same plugin.
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = ["AGENT_SOURCES", "agent_file", "skill_files", "skills_root"]

_AAK_VERSION_RE = re.compile(r'^\s*aak-version:\s*"([^"\n]+)"', re.MULTILINE)

#: Each host's auditor agent in the plugin tree: its folder below `integrations/plugin/`
#: and its file name.
AGENT_SOURCES: dict[str, tuple[str, str]] = {
    "claude": ("hosts/claude/agents", "aak-auditor.md"),
    "copilot": ("com.github.copilot/agents", "aak-auditor.agent.md"),
}

#: What a plugin's agent says that a project's must not, per host. Claude Code names
#: a plugin server's tools `mcp__plugin_<plugin>_<server>__*` and a project server's
#: `mcp__<server>__*`; Copilot names both `<server>/*`. Both agents say the server
#: ships in the plugin, where a project's is in its own MCP config.
_PROJECT_WORDING: dict[str, tuple[tuple[str, str], ...]] = {
    "claude": (
        ("mcp__plugin_agent-audit-kit_agent-audit-kit__*", "mcp__agent-audit-kit__*"),
        ("which ships in the same plugin.", "which this project's MCP config starts."),
    ),
    "copilot": (("which ships in the same plugin.", "which this project's MCP config starts."),),
}


def _bundled(wheel_folder: str, tree_folder: str) -> Path | None:
    here = Path(__file__).resolve().parent
    for candidate in (here / wheel_folder, here.parents[1] / "integrations" / "plugin" / tree_folder):
        if candidate.is_dir():
            return candidate
    return None


def skills_root() -> Path | None:
    """The folder holding one folder per skill, or None when this install has none."""
    return _bundled("skills", "skills")


def agent_file(host: str) -> tuple[str, str]:
    """The file name and text of `host`'s auditor agent, worded for a project install.

    Raises:
        LookupError: no agent for `host`, none in this install, or a plugin agent
            whose wording no longer holds what is reworded here.
    """
    if host not in AGENT_SOURCES:
        raise LookupError(f"agent-audit-kit has no auditor agent for {host}")
    folder, name = AGENT_SOURCES[host]
    root = _bundled(f"agents/{host}", folder)
    if root is None or not (root / name).is_file():
        raise LookupError("this install of agent-audit-kit carries no auditor agent")
    text = (root / name).read_text(encoding="utf-8")
    for plugin, project in _PROJECT_WORDING[host]:
        if plugin not in text:
            raise LookupError(f"the bundled {name} no longer says {plugin!r}")
        text = text.replace(plugin, project)
    return name, text


def skill_files(version: str) -> dict[str, str]:
    """Each skill file by its path below the skills folder (`aak-audit-project/SKILL.md`),
    its release pins set to `version`.

    Raises:
        LookupError: this install carries no skills.
    """
    root = skills_root()
    if root is None:
        raise LookupError("this install of agent-audit-kit carries no skills")
    texts = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*"))
        if path.is_file() and not any(part.startswith((".", "__")) for part in path.relative_to(root).parts)
    }
    pinned = {m.group(1) for text in texts.values() for m in _AAK_VERSION_RE.finditer(text)}
    if len(pinned) != 1:
        raise LookupError(f"the bundled skills pin {len(pinned)} releases, not one")
    (source,) = pinned
    return {name: _repin(text, source, version) for name, text in texts.items()}


def _repin(text: str, source: str, version: str) -> str:
    return (text.replace(f"agent-audit-kit=={source}", f"agent-audit-kit=={version}")
            .replace(f'aak-version: "{source}"', f'aak-version: "{version}"'))
