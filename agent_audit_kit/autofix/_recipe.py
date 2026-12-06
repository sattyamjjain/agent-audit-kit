"""What a recipe is: the function `aak fix` runs for one finding, and how safe it is.

Kept apart from the package's `__init__`, which imports every recipe module, so a
recipe module can import these types while the table is still being built.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from agent_audit_kit.fix import FixAction
    from agent_audit_kit.models import Finding

#: A fix that cannot change what runs: what the agent, its MCP servers or the
#: project's code do is the same after it as before (a `.gitignore` line, a patch
#: release on the line already pinned).
SAFE = "safe"
#: A fix that can change what runs: a server stops loading or starting, a tool call
#: is denied, a different release or endpoint is used. `aak fix` applies these only
#: with `--unsafe-fixes`.
UNSAFE = "unsafe"
#: The recipe labels each fix itself, SAFE or UNSAFE, from the change it makes (a
#: version bump is safe only when it stays on one minor release line).
PER_CHANGE = "per-change"


@dataclass(frozen=True)
class FixRequest:
    """One finding handed to a recipe.

    Attributes:
        project_root: The scanned project; every write stays inside it.
        path: The finding's file (`project_root / finding.file_path`).
        rule_id: The finding's rule.
        dry_run: Plan only: the recipe writes through `fix._write_fix`, which records
            the content instead of writing it.
        finding: The finding itself, for a recipe that fixes one declaration or one
            server of a file (its line, the launch its evidence names).
        include_user_config: The recipe may read this machine's launcher caches
            (`aak fix --include-user-config`); it never writes outside the project.
    """

    project_root: Path
    path: Path
    rule_id: str
    dry_run: bool
    finding: Finding | None = None
    include_user_config: bool = False


@dataclass(frozen=True)
class Recipe:
    """A rule's fix: the function, its safety (`SAFE`, `UNSAFE` or `PER_CHANGE`) and
    a one-line summary for `docs/fix.md` and `aak rule show`."""

    fn: Callable[[FixRequest], FixAction | None]
    safety: str
    summary: str
