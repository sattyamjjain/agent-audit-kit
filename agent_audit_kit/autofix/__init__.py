"""`aak fix`'s recipe table: one `Recipe` per rule, each with its safety.

`fix._apply_fix` dispatches through `RECIPES`; each module here holds the recipes
for one kind of file and exports its own `RECIPES`, merged below. A recipe is
SAFE when it cannot change what runs, UNSAFE when it can, or PER_CHANGE when it
labels each fix itself (a version bump is safe only on one minor line).
`aak fix` applies SAFE fixes by default and UNSAFE ones with `--unsafe-fixes`;
`docs/fix.md` lists every recipe with its safety.

Writes go through `fix._write_fix` (so `fix._write_inside_project` in a real run),
never straight to a path, and a recipe reads the file it rewrites whole, through
`fix._read_text` / `fix._read_bytes`, never through a capped reader.
"""

from __future__ import annotations

from agent_audit_kit.autofix import dependency_pins, langgraph_toolnode, launch_pins, secrets, settings, transport
from agent_audit_kit.autofix._recipe import PER_CHANGE, SAFE, UNSAFE, FixRequest, Recipe


def _merged() -> dict[str, Recipe]:
    table: dict[str, Recipe] = {}
    for module in (settings, secrets, dependency_pins, langgraph_toolnode, launch_pins, transport):
        for rule_id, recipe in module.RECIPES.items():
            if rule_id in table:
                raise RuntimeError(f"two recipes for {rule_id}")
            table[rule_id] = recipe
    return dict(sorted(table.items()))


#: Rule id -> its recipe, for every rule `aak fix` can fix.
RECIPES: dict[str, Recipe] = _merged()

__all__ = ["PER_CHANGE", "RECIPES", "SAFE", "UNSAFE", "FixRequest", "Recipe"]
