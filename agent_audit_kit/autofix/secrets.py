"""Recipes for secrets: AAK-SECRET-006 (SAFE), and AAK-SECRET-007 and AAK-MCP-003 (UNSAFE).

A `.gitignore` line changes what git tracks, not what runs. Moving a literal
secret into an environment reference stops the server starting until the
variable is exported, which is a change to what runs.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

from agent_audit_kit.autofix._recipe import SAFE, UNSAFE, Recipe
from agent_audit_kit.fix import (
    FixAction,
    _newline_in,
    _planned,
    _read_bytes,
    _read_text,
    _write_fix,
    _write_json,
    _write_refusal,
)
from agent_audit_kit.scanners._helpers import ZCODE_SERVER_KEY, mcp_server_maps


def _fix_secret_env_ref(path: Path, project_root: Path, dry_run: bool,
                        rule_id: str = "AAK-SECRET-007") -> FixAction | None:
    """Replace a literal secret in an MCP server ``env`` block with ``${KEY}``, or
    with ``${env:KEY}`` in VS Code's ``servers`` map, the form each client expands.

    Mechanical by this project's own bar (see ``autopr.AUTO_PR_ALLOWLIST``): the edit
    has exactly one correct form, because the variable name is already present as the
    JSON key, and a reviewer confirms it from the diff without reading the program.

    The substitution is the exact inverse of the detection predicate in
    ``scanners/secret_exposure.py`` — same ``MCP_ENV_SECRET_KEYS`` pattern, imported
    rather than restated so the fix cannot drift from what fires. That matters: the
    rule stops firing because the literal is genuinely gone, not because a key the
    client ignores was added. Adding an ignored key is the v0.3.78 defect
    (``deny_stdio_transport``), and this is deliberately the opposite shape.

    The ``${VAR}`` form is attested, not invented: 158 env values across the 748
    public configs in ``benchmarks/data`` already use it, overwhelmingly as
    ``KEY = ${KEY}``.

    Deliberately NOT in ``AUTO_PR_ALLOWLIST``: the server stops working until the
    operator exports the variable, and whether that is a fix or an outage is a
    deployment fact AAK cannot see — the same reason the bind-address swap is listed
    in ``autopr.NON_MECHANICAL``. It is a recipe ``aak fix`` will apply on request,
    not something AAK pushes.

    AAK-MCP-003 runs it too: the engine stands AAK-SECRET-007 down on a literal
    AAK-MCP-003 reports in the same file, so without it the rewrite would leave
    `.cursor/mcp.json` and the other configs both rules read. Run for AAK-MCP-003 it
    rewrites only the literals AAK-MCP-003 reports (`_rewrites`), so in the root
    `.mcp.json`, which AAK-SECRET-007 does not read, a value taken for a setting
    (`MAX_TOKENS`) is left as it is.

    Returns None when nothing matched, so a no-op never reports as a fix. A config
    `_write_refusal` refuses is reported before it is read, matched or not.
    """
    rewrites = _rewrites(rule_id)
    fallback_name = _fallback_rewrites(rule_id)
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    # Plain JSON only. A JSONC config (VS Code's `.vscode/mcp.json` allows comments
    # and trailing commas) is left alone: writing it back through `json.dumps`
    # would delete its comments.
    try:
        data = json.loads(_read_text(path))
    except (json.JSONDecodeError, OSError):
        return None

    rewritten: list[str] = []
    # Both server maps, as the rule reads them. Each server object is the one
    # inside `data`, so the edit lands in the map the server came from, and the
    # dump below writes that map back under its own key. The reference takes the
    # form that map's client expands: VS Code reads `servers` and substitutes
    # `${env:KEY}`, and would pass a bare `${KEY}` to the server as written.
    # ZCode expands no reference in a config-file server at all, so its map is
    # left as it is rather than rewritten into a literal the server cannot use.
    for map_key, servers in mcp_server_maps(data, path):
        if map_key == ZCODE_SERVER_KEY:
            continue
        form = "${env:%s}" if map_key == "servers" else "${%s}"
        for server_cfg in servers.values():
            if not isinstance(server_cfg, dict):
                continue
            env = server_cfg.get("env")
            if not isinstance(env, dict):
                continue
            for key, value in list(env.items()):
                if not isinstance(value, str) or not value:
                    continue
                # A key written as a `${NAME:-default}` fallback keeps the reference
                # and loses the fallback: NAME is the variable the config already reads.
                name = fallback_name(str(key), value)
                if name is not None:
                    env[key] = form % name
                    rewritten.append(key)
                    continue
                if not rewrites(str(key), value):
                    continue
                if re.match(r"^\$\{.+\}$", value):
                    continue  # already a reference
                env[key] = form % key
                rewritten.append(key)

    if not rewritten:
        return None

    refused = _write_json(path, data, project_root, dry_run=dry_run)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)

    names = ", ".join(sorted(set(rewritten)))
    return FixAction(
        rule_id,
        str(path),
        f"Replaced literal secret with an environment reference for: {names} "
        "(export the variable before starting the server, and rotate the exposed value)",
        not dry_run,
        writes=True,
    )


def _rewrites(rule_id: str) -> Callable[[str, str], bool]:
    """Which env literals the recipe rewrites for `rule_id`: the inverse of that
    rule's own detection predicate, imported from its scanner so the fix cannot drift
    from what fires (imported here rather than at module scope to keep fix.py free
    of a hard dependency on any individual scanner module)."""
    if rule_id == "AAK-MCP-003":
        from agent_audit_kit.scanners.mcp_config import SECRET_KEY_PATTERNS, _could_be_credential

        return lambda key, value: bool(SECRET_KEY_PATTERNS.search(key)) and _could_be_credential(key, value)
    from agent_audit_kit.scanners.secret_exposure import MCP_ENV_SECRET_KEYS

    return lambda key, value: bool(MCP_ENV_SECRET_KEYS.search(key))


def _fallback_rewrites(rule_id: str) -> Callable[[str, str], str | None]:
    """The variable a `${NAME:-default}` value reads when `rule_id` reports its default
    as a key, else None: the inverse of that rule's fallback arm, imported from its
    scanners as `_rewrites` imports the literal one."""
    from agent_audit_kit.scanners.secret_exposure import MCP_ENV_SECRET_KEYS, key_fallback

    if rule_id == "AAK-MCP-003":
        from agent_audit_kit.scanners.mcp_config import SECRET_KEY_PATTERNS, _could_be_credential

        def mcp_003(key: str, value: str) -> str | None:
            found = key_fallback(value) if SECRET_KEY_PATTERNS.search(key) else None
            return found[0] if found is not None and _could_be_credential(key, found[1]) else None

        return mcp_003

    def secret_007(key: str, value: str) -> str | None:
        found = key_fallback(value) if MCP_ENV_SECRET_KEYS.search(key) else None
        return found[0] if found is not None else None

    return secret_007


def _fix_env_gitignore(project_root: Path, dry_run: bool) -> FixAction:
    """Add .env patterns to .gitignore, unless it already ignores every root env file.

    Coverage is judged as AAK-SECRET-006 judges it (`_gitignore_rules`). A substring
    test here, `".env" in content`, read `!.env.example`, `# .env` or `.envrc` as
    covering `.env`, so the fix reported the finding fixed and wrote nothing. The
    patterns go at the end, where the last match decides, so a template the file took
    back with `!` (`!.env.example`) is taken back again after them.

    The decision uses the rule's read; the write appends to the file through
    `_write_inside_project`, leaving every byte already there as it was. Rewritten from
    that read, bounded to 1,000,000 bytes and decoded with replacement, a longer file lost
    its tail, and `rstrip()` turned a last line `secret\\ ` into `secret\\`, which git
    reads differently. A `.gitignore` that is a link, a FIFO or anything but a regular
    file is refused, and so reported in a dry run too, and the read takes only a regular
    file (`_read_bytes`), so one put in its place after that look is not read through
    or waited on either.
    """
    from agent_audit_kit.scanners.secret_exposure import (
        _ENV_TEMPLATE_SUFFIXES,
        _gitignore_ignores,
        _gitignore_rules,
        _read_gitignore,
        _root_env_files,
        gitignore_text,
    )

    gitignore = project_root / ".gitignore"
    try:
        names = [path.name for path in _root_env_files(project_root)] or [".env"]
        planned = _planned(gitignore)
        current = gitignore_text(planned) if planned is not None else _read_gitignore(project_root)
        rules = _gitignore_rules(current or "")
        writes = not all(_gitignore_ignores(rules, name) for name in names)
        if writes:
            refused = _write_refusal(gitignore, project_root)
            if refused is not None:
                return FixAction("AAK-SECRET-006", ".gitignore", f"Failed to fix: {refused}", False)
            try:
                raw = _read_bytes(gitignore)
            except FileNotFoundError:
                raw = b""
            templates = tuple(suffix.encode() for suffix in _ENV_TEMPLATE_SUFFIXES)
            kept = [
                line.strip() for line in raw.splitlines()
                if line.strip().startswith(b"!") and line.strip().lower().endswith(templates)
            ]
            # In the line ending the file already uses, so a CRLF .gitignore stays CRLF.
            nl = _newline_in(raw).encode()
            block = b"" if not raw else nl if raw.endswith(b"\n") else nl + nl
            block += nl.join((b"# Environment files", b".env", b".env.*", *kept)) + nl
            refused = _write_fix(gitignore, block, project_root, dry_run, mode="append")
            if refused is not None:
                return FixAction("AAK-SECRET-006", ".gitignore", f"Failed to fix: {refused}", False)
        return FixAction(
            "AAK-SECRET-006",
            ".gitignore",
            "Added .env patterns to .gitignore",
            not dry_run,
            writes=writes,
        )
    except OSError:
        return FixAction("AAK-SECRET-006", ".gitignore", "Failed to fix", False)


_ENV_REF_SUMMARY = "Replaces a literal secret in a server's `env` with `${KEY}` (`${env:KEY}` in VS Code's `servers`)."

RECIPES: dict[str, Recipe] = {
    "AAK-SECRET-006": Recipe(
        lambda r: _fix_env_gitignore(r.project_root, r.dry_run), SAFE,
        "Appends `.env` and `.env.*` to the root `.gitignore`, keeping `!` templates last.",
    ),
    "AAK-SECRET-007": Recipe(
        lambda r: _fix_secret_env_ref(r.path, r.project_root, r.dry_run, r.rule_id), UNSAFE, _ENV_REF_SUMMARY,
    ),
    "AAK-MCP-003": Recipe(
        lambda r: _fix_secret_env_ref(r.path, r.project_root, r.dry_run, r.rule_id), UNSAFE, _ENV_REF_SUMMARY,
    ),
}
