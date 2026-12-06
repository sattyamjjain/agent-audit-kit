"""`aak mcp serve`: AgentAuditKit as a local, offline MCP server over stdio.

A stdlib JSON-RPC server, not the `mcp` SDK: the SDK needs Python 3.10 or later
(AAK supports 3.9) and brings pydantic, anyio, starlette, uvicorn, jsonschema and
an HTTP client with it. The modules:

- `protocol`: the stdio loop on `mcp_wire.framing`, dispatch, and version
  negotiation for 2026-07-28 and the four earlier revisions;
- `tools`: the eight read-only tools and the two that write (`--allow-write`), each
  a handler over code an `aak` command runs;
- `schemas`: each tool's input and output JSON Schema, and the validator its
  arguments go through.

Read-only by default, offline always: no tool takes a network flag and nothing
here imports `verification`, `llm_scan`, `pq_probe`, `advisories` or `live`, so
no configured server is ever started (tests/test_mcp_server_offline.py). docs/mcp-server.md
is the user's page.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import IO

__all__ = ["NO_PROJECT", "default_root", "plugin_without_project", "serve"]

#: What a tool that reads the project answers when `plugin_without_project` holds.
NO_PROJECT = (
    "this server was started by a plugin in the plugin's own directory, and the host did not say "
    "which project is open, so it reads no project files; run the aak-audit-project skill, or add "
    "the server to the project's own MCP config with --root (docs/mcp-server.md)"
)


def default_root() -> Path:
    """`CLAUDE_PROJECT_DIR` when set (Claude Code sets it for a plugin's server),
    else the working directory."""
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    return Path(env) if env else Path.cwd()


def plugin_without_project() -> bool:
    """True when the default root would be a plugin's own directory.

    An Agent Plugins host (Codex, Copilot CLI, VS Code, Grok Build, Kiro) starts a
    plugin's stdio server in the plugin root and names that root in `PLUGIN_ROOT`
    (Agent Plugins 1.0, sections 7.2.1 and 9.1), and the specification gives a
    server no variable for the open project. Reading the working directory there
    would scan the plugin and report its findings as the project's. Only for a
    server started without `--root` and without `CLAUDE_PROJECT_DIR`.
    """
    if os.environ.get("CLAUDE_PROJECT_DIR"):
        return False
    plugin = os.environ.get("PLUGIN_ROOT")
    if not plugin:
        return False
    try:
        here, plugin_root = Path.cwd().resolve(), Path(plugin).resolve()
    except OSError:
        return False
    return here == plugin_root or plugin_root in here.parents


def serve(
    root: Path,
    *,
    allow_write: bool = False,
    allow_user_config: bool = False,
    allow_outside_root: bool = False,
    max_result_bytes: int | None = None,
    log_level: str = "warning",
    no_project: bool = False,
    stdin: IO[bytes] | None = None,
    stdout: IO[bytes] | None = None,
) -> int:
    """Answer MCP requests on stdin until it closes; 0 at EOF.

    Args:
        root: The project root every `path` argument is read under.
        allow_write: List and run `aak_apply_fix` and `aak_pin_write`.
        allow_user_config: Let `aak_scan_project` read the user's home configs.
        allow_outside_root: Let a `path` argument leave the root.
        max_result_bytes: The largest tool result, in bytes of JSON.
        log_level: stderr logging: debug, info, warning or error.
        no_project: `root` is not a project (`plugin_without_project`): every
            tool that reads project files answers `NO_PROJECT` instead.
        stdin, stdout: The byte streams (default: the process's).
    """
    from agent_audit_kit.mcp_server import protocol
    from agent_audit_kit.mcp_server.tools import ToolContext

    logger = logging.getLogger("agent_audit_kit.mcp_server")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("aak mcp serve: %(levelname)s %(message)s"))
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(log_level.upper())
    ctx = ToolContext(
        root=root.resolve(),
        allow_write=allow_write,
        allow_user_config=allow_user_config,
        allow_outside_root=allow_outside_root,
        no_project=NO_PROJECT if no_project else "",
    )
    server = protocol.Server(ctx, max_result_bytes=max_result_bytes or protocol.MAX_RESULT_BYTES)
    if no_project:
        logger.warning("%s", NO_PROJECT)
    logger.info("serving %d tools for %s", len(server.tools), ctx.root)
    return protocol.run(server, stdin or sys.stdin.buffer, stdout or sys.stdout.buffer)
