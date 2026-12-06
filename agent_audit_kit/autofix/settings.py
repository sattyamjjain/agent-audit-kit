"""Recipes for Claude Code's settings: AAK-TRUST-001, -004 and -007.

All three are UNSAFE: each changes what the agent may start or run (project MCP
servers stop loading without approval, three shell commands are denied, no
project server is approved until one is listed).
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_audit_kit.autofix._recipe import UNSAFE, Recipe
from agent_audit_kit.fix import FixAction, _read_text, _write_json, _write_refusal


def _fix_enable_all_mcp(path: Path, project_root: Path, dry_run: bool) -> FixAction:
    """Set enableAllProjectMcpServers to false.

    The settings file is read and written only as `_write_refusal` allows: the rule
    reads a link, so a settings file linked out of the project reached this recipe,
    which wrote the JSON over whatever the link named.
    """
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction("AAK-TRUST-001", str(path), f"Failed to fix: {refused}", False)
    try:
        data = json.loads(_read_text(path))
        data["enableAllProjectMcpServers"] = False
        refused = _write_json(path, data, project_root, dry_run=dry_run)
        if refused is not None:
            return FixAction("AAK-TRUST-001", str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            "AAK-TRUST-001",
            str(path),
            "Set enableAllProjectMcpServers to false",
            not dry_run,
            writes=True,
        )
    except (json.JSONDecodeError, OSError):
        return FixAction("AAK-TRUST-001", str(path), "Failed to fix", False)


def _fix_missing_deny(path: Path, project_root: Path, dry_run: bool) -> FixAction:
    """Add default deny rules to the permissions block, reading and writing the
    settings file only as `_write_refusal` allows."""
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction("AAK-TRUST-004", str(path), f"Failed to fix: {refused}", False)
    try:
        data = json.loads(_read_text(path))
        perms = data.setdefault("permissions", {})
        writes = not perms.get("deny")
        if writes:
            perms["deny"] = [
                "Bash(rm -rf *)",
                "Bash(curl *)",
                "Bash(wget *)",
            ]
            refused = _write_json(path, data, project_root, dry_run=dry_run)
            if refused is not None:
                return FixAction("AAK-TRUST-004", str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            "AAK-TRUST-004",
            str(path),
            "Added default deny rules",
            not dry_run,
            writes=writes,
        )
    except (json.JSONDecodeError, OSError):
        return FixAction("AAK-TRUST-004", str(path), "Failed to fix", False)


def _fix_missing_allowlist(path: Path, project_root: Path, dry_run: bool) -> FixAction:
    """Add an empty enabledMcpjsonServers allowlist, reading and writing the settings
    file only as `_write_refusal` allows. The rule takes the present key as the
    allowlist, an empty list included, so this clears AAK-TRUST-007 (#1060)."""
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction("AAK-TRUST-007", str(path), f"Failed to fix: {refused}", False)
    try:
        data = json.loads(_read_text(path))
        writes = "enabledMcpjsonServers" not in data
        if writes:
            data["enabledMcpjsonServers"] = []
            refused = _write_json(path, data, project_root, dry_run=dry_run)
            if refused is not None:
                return FixAction("AAK-TRUST-007", str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            "AAK-TRUST-007",
            str(path),
            "Added empty enabledMcpjsonServers allowlist",
            not dry_run,
            writes=writes,
        )
    except (json.JSONDecodeError, OSError):
        return FixAction("AAK-TRUST-007", str(path), "Failed to fix", False)


RECIPES: dict[str, Recipe] = {
    "AAK-TRUST-001": Recipe(
        lambda r: _fix_enable_all_mcp(r.path, r.project_root, r.dry_run), UNSAFE,
        "Sets `enableAllProjectMcpServers` to false.",
    ),
    "AAK-TRUST-004": Recipe(
        lambda r: _fix_missing_deny(r.path, r.project_root, r.dry_run), UNSAFE,
        "Adds deny rules for a recursive delete, `curl` and `wget` when `permissions.deny` is empty.",
    ),
    "AAK-TRUST-007": Recipe(
        lambda r: _fix_missing_allowlist(r.path, r.project_root, r.dry_run), UNSAFE,
        "Adds an empty `enabledMcpjsonServers` allowlist.",
    ),
}
