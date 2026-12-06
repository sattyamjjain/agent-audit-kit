"""Which modules name a rule id in their code.

Read from the code, not written by hand: `named_in_code` parses every module under
a package (except the registry, `rules/`, which defines every id and so proves
nothing) and records which contain the id as a string literal outside docstrings.
A comment never reaches the AST, and a docstring is an expression statement, so
a module whose docstring says it "fires AAK-MCP-011..020" is not credited with
ten ids it may not emit.

Two readers: the rule help pages (`scripts/rule_pages.py`, each page's Scanner
row) and `aak scan --machine`, whose "Rules evaluated" counts the rules the
scanners that ran name, not the whole registry (`rules_named_by`).
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

__all__ = ["named_in_code", "rules_named_by"]

#: The registry defines every id, so finding an id there proves nothing.
_REGISTRY_DIR = "rules"


def _code_literals(path: Path) -> set[str]:
    """Every string literal in ``path``'s code, docstrings and comments excluded.

    A docstring is a bare expression statement, so any ``ast.Expr`` wrapping a
    string is prose, including the string-after-assignment "attribute docstring"
    convention. Comments never reach the AST at all, which is the other half of
    why this is an AST walk and not ``grep``.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    prose = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in prose
    }


def named_in_code(package_dir: Path, rule_ids: Iterable[str]) -> dict[str, tuple[str, ...]]:
    """Map each rule id to the modules that contain it as a string literal in code.

    Paths are posix and start at the package directory's own name
    (``agent_audit_kit/scanners/mcp_config.py``), so they read as repository
    paths. A rule absent from the result is named by no module at all.
    """
    wanted = set(rule_ids)
    found: dict[str, set[str]] = {}
    for path in sorted(package_dir.rglob("*.py")):
        relative = path.relative_to(package_dir)
        if relative.parts[0] == _REGISTRY_DIR:
            continue
        module = f"{package_dir.name}/{relative.as_posix()}"
        for literal in _code_literals(path) & wanted:
            found.setdefault(literal, set()).add(module)
    return {rule_id: tuple(sorted(modules)) for rule_id, modules in found.items()}


@lru_cache(maxsize=None)
def _module_rule_ids(module: str) -> frozenset[str]:
    from agent_audit_kit.rules.builtin import all_rule_ids

    loaded = sys.modules.get(module)
    source = getattr(loaded, "__file__", None)
    if not source or not source.endswith(".py"):
        return frozenset()
    try:
        literals = _code_literals(Path(source))
    except (OSError, SyntaxError, ValueError):
        return frozenset()
    return frozenset(literals & set(all_rule_ids()))


def rules_named_by(modules: Iterable[str]) -> set[str]:
    """The registry's rule ids that the imported modules given name in their code.

    Args:
        modules: Dotted module names (a registration's ``scan_fn.__module__``).
    """
    out: set[str] = set()
    for module in modules:
        out |= _module_rule_ids(module)
    return out
