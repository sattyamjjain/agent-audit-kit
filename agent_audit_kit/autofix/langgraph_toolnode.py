"""Codemod: rewrite ToolNode(positional-list) -> ToolNode(tools=[...]).

Pairs with AAK-LANGGRAPH-TOOLNODE-LIST-REGRESSION-001. Applied by `aak fix` (the
recipe `_fix_langgraph_toolnode` below, UNSAFE: it changes the call the project's
code makes) and by `aak suggest SARIF --apply-trivial`, which runs the same fixes.
A bare name (`ToolNode(tools_list)`) is not rewritten.

The rewrite is text-level: ToolNode([a, b]) -> ToolNode(tools=[a, b]). It is
idempotent, so re-running cannot double-apply.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent_audit_kit.autofix._recipe import UNSAFE, Recipe
from agent_audit_kit.fix import FixAction, _read_text, _write_fix, _write_refusal

_REWRITE_RE = re.compile(
    r"""
    (\bToolNode\s*\()
    (\s*\[)
    """,
    re.VERBOSE,
)


def fix(text: str) -> str:
    """Rewrite ``ToolNode([...]`` -> ``ToolNode(tools=[...]``.

    Idempotent on already-rewritten code.
    """
    return _REWRITE_RE.sub(r"\1tools=\2", text)


def _fix_langgraph_toolnode(path: Path, project_root: Path, dry_run: bool) -> FixAction | None:
    """Apply the ``ToolNode([...]) -> ToolNode(tools=[...])`` codemod.

    The codemod itself already lived here but was only reachable from
    ``suggest --apply-trivial``, so the rule's ``AUTO_PR_ALLOWLIST`` entry was dead:
    ``run_fixes`` never produced an action for it. Wiring it into `aak fix` made the
    existing claim true.

    Returns None when the codemod is a no-op, so an unchanged file never reports as
    a fix (the rewrite is idempotent, so re-running is safe). A source file
    `_write_refusal` refuses is reported before it is read, so a link is refused
    whether or not the codemod would have changed what it names.
    """
    rule_id = "AAK-LANGGRAPH-TOOLNODE-LIST-REGRESSION-001"
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    try:
        # Line ends as they are (`newline=""`): the rewrite inserts `tools=` and
        # leaves every other byte, so a CRLF file stays CRLF on every OS.
        text = _read_text(path, encoding="utf-8", newline="")
    except OSError:
        return FixAction(rule_id, str(path), "Unable to read file", False)

    new_text = fix(text)
    if new_text == text:
        return None
    refused = _write_fix(path, new_text.encode("utf-8"), project_root, dry_run)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    return FixAction(
        rule_id,
        str(path),
        "Rewrote ToolNode(positional list) to ToolNode(tools=[...])",
        not dry_run,
        writes=True,
    )


RECIPES: dict[str, Recipe] = {
    "AAK-LANGGRAPH-TOOLNODE-LIST-REGRESSION-001": Recipe(
        lambda r: _fix_langgraph_toolnode(r.path, r.project_root, r.dry_run), UNSAFE,
        "Rewrites `ToolNode([...])` to `ToolNode(tools=[...])`.",
    ),
}
