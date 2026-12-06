#!/usr/bin/env python3
"""Regenerate, or check, the agent plugin's files that are rendered from code.

The plugin in `integrations/plugin/` (docs/agent-plugin.md) packages what already
exists, so each file below is rendered from the code that owns it rather than
written a second time by hand:

- `mcp.json` (Agent Plugins 1.0: Codex, Copilot CLI, VS Code, Grok Build, Kiro) and
  `.mcp.json` (Claude Code): the MCP server, launched exactly as the PyPI package of
  the MCP Registry entry `integrations/mcp-registry/server.json` names it,
  `uvx agent-audit-kit==X mcp serve`;
- `gemini-extension.json`'s `mcpServers` (the rest of that file is hand-written);
- `.lsp.json`: the language server, `uvx agent-audit-kit==X inspect-ide --serve`, for
  the extensions `agent_audit_kit.ide.selectors.extension_languages()` maps;
- the hook files, from the renderers `aak integrate` uses
  (`agent_audit_kit.integrate.hosts.render_hooks`): `hosts/claude/hooks.json`,
  `hosts/codex/hooks.json`, `hosts/cursor/hooks.json` and
  `com.github.copilot/hooks/hooks.json`.

Every pin is `agent_audit_kit.__version__`. The release sync
(`scripts/sync_repo_metadata.py --write`) moves the same pins in place, so `--check`
stays clean after a cut without re-running this script.

Usage:
    python scripts/gen_plugin_files.py            # rewrite the files
    python scripts/gen_plugin_files.py --check    # exit 1 if any differs

Callers: `make plugin-files` / `make plugin-files-check`, and
`tests/test_plugin_tree.py`, which asserts the same equality on every pytest run.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN = REPO_ROOT / "integrations" / "plugin"
REGISTRY_ENTRY = REPO_ROOT / "integrations" / "mcp-registry" / "server.json"

#: The Agent Plugins 1.0 schema a root `mcp.json` names.
MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
#: The name every host lists the server under: Claude Code's tool names are
#: `mcp__plugin_agent-audit-kit_agent-audit-kit__<tool>`, Copilot's `agent-audit-kit/<tool>`.
SERVER = "agent-audit-kit"

#: Each host's hook file in the plugin, by `aak hook` host. Gemini CLI gets no hook
#: file here (its extension takes MCP servers and skills; `aak integrate gemini`
#: writes its hooks), nor do Kiro and Antigravity, whose plugin formats carry none.
HOOK_FILES: dict[str, str] = {
    "claude": "hosts/claude/hooks.json",
    "codex": "hosts/codex/hooks.json",
    "cursor": "hosts/cursor/hooks.json",
    "copilot": "com.github.copilot/hooks/hooks.json",
}


def _import_package() -> None:
    """Import `agent_audit_kit` from this checkout, not an installed copy."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


def _dump(doc: Any) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def server_args(version: str, registry_entry: Path = REGISTRY_ENTRY) -> list[str]:
    """The uvx arguments the Registry entry's PyPI package launches, pinned to `version`."""
    entry = json.loads(registry_entry.read_text(encoding="utf-8"))
    (package,) = [p for p in entry["packages"] if p.get("registryType") == "pypi"]
    if package.get("runtimeHint") != "uvx":
        raise SystemExit(f"{registry_entry.name}: the PyPI package is not launched through uvx")
    return [f"{package['identifier']}=={version}"] + [str(a["value"]) for a in package["packageArguments"]]


def rendered(
    version: str | None = None, plugin_dir: Path = PLUGIN, registry_entry: Path = REGISTRY_ENTRY,
) -> dict[Path, str]:
    """Each generated file's text, by path, for `version` (default: this checkout's)."""
    _import_package()
    from agent_audit_kit import __version__
    from agent_audit_kit.ide import selectors
    from agent_audit_kit.integrate.hosts import HookOptions, render_hooks

    version = version or __version__
    args = server_args(version, registry_entry)
    stdio = {"type": "stdio", "command": "uvx", "args": args}
    out: dict[Path, str] = {
        plugin_dir / "mcp.json": _dump({"$schema": MCP_SCHEMA, "mcpServers": {SERVER: stdio}}),
        plugin_dir / ".mcp.json": _dump({"mcpServers": {SERVER: stdio}}),
        plugin_dir / ".lsp.json": _dump({SERVER: {
            "command": "uvx",
            "args": [f"agent-audit-kit=={version}", "inspect-ide", "--serve"],
            "extensionToLanguage": selectors.extension_languages(),
        }}),
    }
    gemini_path = plugin_dir / "gemini-extension.json"
    gemini = json.loads(gemini_path.read_text(encoding="utf-8"))
    gemini["mcpServers"] = {SERVER: {"command": "uvx", "args": args}}
    out[gemini_path] = _dump(gemini)
    options = HookOptions(version=version)
    for host, relative in HOOK_FILES.items():
        out[plugin_dir / relative] = _dump(render_hooks(host, options))
    return out


def check() -> int:
    """0 when every file holds exactly what the generator writes, else 1."""
    stale = []
    for target, want in rendered().items():
        try:
            have = target.read_text(encoding="utf-8")
        except OSError:
            have = None
        if have != want:
            stale.append(target.relative_to(REPO_ROOT).as_posix())
    if stale:
        print(f"plugin-files-check: {', '.join(stale)} differ(s) from what the generator writes; "
              "run `make plugin-files` and commit the result.")
        return 1
    print("plugin-files-check: the plugin's rendered files match the code they come from.")
    return 0


def write() -> int:
    for target, text in rendered().items():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"wrote {target.relative_to(REPO_ROOT).as_posix()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="Fail if a committed file is stale.")
    args = parser.parse_args(argv)
    return check() if args.check else write()


if __name__ == "__main__":
    raise SystemExit(main())
