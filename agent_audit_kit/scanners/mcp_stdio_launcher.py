"""MCP stdio launcher-injection scanner — CVE-2026-40933 class.

Flags MCP **stdio** server definitions (`command` + `args` inside a
`mcpServers` / `servers` block) that either:

  1. launch a shell-style interpreter (`npx`, `node`, `bash`, `sh`,
     `python`) with a code-execution flag (`-c`, `-e`, `--eval`), or
  2. carry a template / interpolation token (`${...}` embedded in a larger
     string, `{{...}}`, `%s`) in the argv that is not a pinned static literal.

Either shape makes the launched process an arbitrary-code sink. This is the
**CVE-2026-40933** class: Flowise < 3.1.0 unsafely serialised stdio commands
in its MCP adapter, so an authenticated actor could register a stdio server
whose allowlisted launcher (e.g. `npx`) was combined with `-c` to run
arbitrary OS commands (CWE-78, CVSS 9.9).

This is a **config-level** detector. It is deliberately distinct from:
  - ``AAK-MCP-002`` (mcp_config.py) — inspects only the ``command`` *string*
    for ``sh -c``/``bash -c`` wrappers and shell metacharacters; never ``args``.
  - ``AAK-MCP-STDIO-CMD-INJ-001..004`` (mcp_stdio_params.py / stdio_injection.py)
    — source-code taint on ``StdioServerParameters(command=tainted)``.
A standalone env reference (``${VAR}``) is treated as pinned and does not fire.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    make_finding,
    relative_posix,
    strip_vscode_variables,
)
from agent_audit_kit.scanners._mcp_dialects import load

_RULE_ID = "AAK-MCP-STDIO-LAUNCHER-INJECT-001"

# Shell-style interpreters that execute code passed on the command line.
_SHELL_LAUNCHERS = frozenset({"npx", "node", "bash", "sh", "python", "python3"})

# Code-execution flags for those interpreters.
_EXEC_FLAGS = frozenset({"-c", "-e", "-eval", "--eval"})

# A standalone env reference is considered "pinned" (host-resolved), e.g.
# "${GITHUB_TOKEN}" — safe, does not fire the interpolation arm.
_STANDALONE_ENV_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")


def _find_mcp_configs(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    """The MCP configs read here: every client's at the root, in its own dialect,
    and every `*mcp*.json` and publisher manifest below it (`surfaces.mcp_config_files`);
    the user's and the machine-wide ones as the scope asks (`surfaces.scoped_mcp_config_files`)."""
    return surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    )


def _argv_tokens(cfg: dict[str, Any]) -> tuple[str, list[str]]:
    """Return (launcher_basename, remaining_tokens) for a server cfg.

    ``command`` may be a string ("npx" or "npx -c ...") or a list. The
    launcher is the basename of the first token; remaining command tokens are
    merged with ``args`` so the split form `{"command":"npx","args":["-c",…]}`
    and the inline form `{"command":"npx -c …"}` are handled identically.
    """
    command = cfg.get("command")
    if isinstance(command, list):
        cmd_tokens = [str(t) for t in command]
    elif isinstance(command, str):
        cmd_tokens = command.split()
    else:
        cmd_tokens = []

    if not cmd_tokens:
        return "", []

    launcher = os.path.basename(cmd_tokens[0])
    rest = cmd_tokens[1:]

    raw_args = cfg.get("args")
    if isinstance(raw_args, list):
        rest = rest + [str(a) for a in raw_args if isinstance(a, (str, int, float))]
    return launcher, rest


def _interpolation_hit(token: str) -> bool:
    """True if a token carries a non-pinned template/interpolation token.

    VS Code variables are removed first. VS Code substitutes `${workspaceFolder}`,
    `${input:token}` and their kind itself, from the workspace path, the user's
    own prompt and their environment, and passes the result as a literal argv
    element, so they are neither a template an adapter fills nor a value an
    attacker reaches. On main this rule fired 32 times in 28 of 190 real
    `.vscode/mcp.json` files, 31 of them on such a variable.
    """
    token = strip_vscode_variables(token)
    if "{{" in token and "}}" in token:
        return True
    if "%s" in token:
        return True
    if "${" in token:
        # A standalone env reference (the whole token is exactly ${VAR}) is
        # host-resolved and treated as pinned; anything else (embedded in a
        # larger string, multiple refs, expressions) fires.
        return not _STANDALONE_ENV_RE.match(token.strip())
    return False


def _evaluate_server(launcher: str, tokens: list[str]) -> str | None:
    """Return a reason string if the server cfg is risky, else None."""
    # Arm 1: shell-style launcher + a code-execution flag.
    if launcher in _SHELL_LAUNCHERS:
        for tok in tokens:
            if tok in _EXEC_FLAGS:
                return (
                    f"launcher '{launcher}' invoked with execution flag "
                    f"'{tok}' — arbitrary code sink"
                )
    # Arm 2: a non-pinned interpolation token anywhere in the argv.
    for tok in tokens:
        if _interpolation_hit(tok):
            return (
                f"argv carries a non-pinned interpolation token "
                f"({tok!r}) — value is not a static literal"
            )
    return None


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Scan MCP config files for stdio launcher-injection shapes.

    Args:
        project_root: The root directory of the project to scan.
        include_user_config: Also read every client's user MCP config the surface table lists.
        surface_scope: `machine` reads the user's and the machine-wide MCP configs alone.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for config_path in _find_mcp_configs(project_root, include_user_config, surface_scope):
        config = load(config_path, errors="ignore")
        if config is None:
            continue

        rel_path = (
            relative_posix(config_path, project_root)
            if config_path.is_relative_to(project_root)
            else str(config_path)
        )
        scanned_files.add(rel_path)

        # `mcpServers` (Claude, Cursor, ...), VS Code's `servers`, and each other
        # client's map in the same shape (`_mcp_dialects`).
        unplaced: list[tuple[Finding, object, str | None]] = []
        for server_name, cfg, _map in config.servers():
            # stdio transport only: an entry with a `url` (and no `command`)
            # is an HTTP/SSE server — out of scope for launcher injection.
            if not cfg.get("command"):
                continue
            launcher, tokens = _argv_tokens(cfg)
            if not launcher:
                continue
            reason = _evaluate_server(launcher, tokens)
            if reason is None:
                continue
            unplaced.append((make_finding(
                _RULE_ID,
                rel_path,
                (
                    f"MCP stdio server '{server_name}': {reason} — "
                    f"CVE-2026-40933 class. Pin command to a concrete "
                    f"executable and pass only static literal args."
                ),
            ), server_name, server_name))
        # Every reported server's line in one pass over the file, not one search of it per server.
        findings.extend(config.place(unplaced))

    return findings, scanned_files
