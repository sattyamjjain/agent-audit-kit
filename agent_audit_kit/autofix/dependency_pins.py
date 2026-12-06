"""Recipes that raise a dependency to the release that fixes it.

* AAK-LANGCHAIN-001, -003 and AAK-NEO4J-001 raise through their rule's own pin
  (`_fix_raised_pin`); AAK-LITELLM-CVE-2026-30623-PIN-001 and AAK-FLOWISE-001
  rewrite requirement lines and package.json maps to an open floor.
* Every rule of the CVE pin table (`mcp_cve_pins_2026_07._PINS`) whose rows all
  name a fixed release (`TABLE_RULES`) raises the declaration it reports to that
  release (`_fix_table_pin`).
* AAK-KNOWN-VULN-001 raises the exactly pinned declaration it reports to the
  release the offline advisory feed names as the fix (`_fix_known_vuln`).

The last two read the manifest as the rule does and rewrite it through
`_dependency_pins.raise_to_fix`, which keeps an exact pin exact (`==1.2.21`
becomes `==1.2.22`), keeps a range's upper bound, and checks the result with the
rule's own policy before anything is written. They rewrite requirements files,
pyproject.toml and package.json only; a lockfile or an MCP config launch is left
for the user to re-lock or re-pin, and the action says so.

A bump's safety is decided per change (`bump_safety`): SAFE when every
declaration it rewrites stays on the minor release line of the fix
(`==1.2.21` to `==1.2.22`), UNSAFE when it crosses one or leaves the upper bound
open (`==1.2.21` to `>=1.2.22`, which lets a resolver pick 2.0).
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

from agent_audit_kit.autofix._recipe import PER_CHANGE, SAFE, UNSAFE, FixRequest, Recipe
from agent_audit_kit.fix import (
    FixAction,
    _as_written,
    _planned,
    _read_bytes,
    _read_text,
    _write_fix,
    _write_json,
    _write_refusal,
)
from agent_audit_kit.scanners._versions import TOP, ZERO, Ver, exact_version, parse_range, parse_version


def bump_safety(changes: tuple[tuple[str, str, str], ...], fixed: Ver) -> str:
    """SAFE when every rewritten declaration admitted, and now admits, only releases on
    the fix's minor line (`fixed`'s first two numbers), else UNSAFE.

    `changes` is `raise_to_fix`'s (old version text, new version text, dialect). A
    range with no lower bound (`<1.2.22`) or no upper one (`>=1.2.22`) is UNSAFE."""
    if not changes:
        return UNSAFE
    line_lo: Ver = (fixed[0], fixed[1], 0)
    line_hi: Ver = (fixed[0], fixed[1] + 1, 0)
    for old, new, dialect in changes:
        before = parse_range(old, dialect)
        after = parse_range(new, dialect)
        if not before or not after:
            return UNSAFE
        for lo, hi in (*before, *after):
            if lo == ZERO or lo < line_lo or hi == TOP or hi > line_hi:
                return UNSAFE
    return SAFE


# A requirement line's optional operator, with the blanks after it. The pin
# patterns below start at `^[^\S\n]*`, not `^\s*`: with MULTILINE, `^\s*` started
# at every line of a run of blank lines and read to its end, and the two `\s*`
# around an optional operator split a run of blanks every way, so either shape
# took the square of its length. A blank line before a pin is no longer part of
# the match, and the replacement wrote it back anyway, so the text comes out the
# same.
_PIN_OPERATOR = r"(?:(?:==|>=|<=|<|>|~=|!=)\s*)?"


# The version pins `aak fix` raises through their rule's own reader, so a fix
# rewrites every declaration the rule reports and nothing it does not.
_RAISED_PIN_RULES = frozenset({"AAK-LANGCHAIN-001", "AAK-LANGCHAIN-003", "AAK-NEO4J-001"})


def _fix_raised_pin(path: Path, rule_id: str, project_root: Path, dry_run: bool) -> FixAction:
    """Raise a pinned package to its fix wherever the rule reads it.

    The bumps for these rules matched `name op version` at the start of a
    requirement line and judged the first number, as the rules did before they
    moved onto `_dependency_pins`. So `aak fix` answered "No langchain-core pin
    below the fix" for `langchain-core<1.2.22`, which the rule reports, could
    not see a pin with extras, and refused pyproject.toml, where the rules read
    PEP 621 and Poetry tables. `raise_to_fix` reads the file as the rule does,
    rewrites every declaration that admits an affected release, and checks the
    result against the rule before anything is written. AAK-LANGCHAIN-001 and
    -003 both raise langchain-core, and whichever runs second finds nothing
    below its floor, so a pin is never lowered.

    It runs through `_raise_all`, the pin-table and advisory recipes' path, so
    the three share one bump policy: an exact pin stays exact and moves to the
    fix (`==1.2.21` becomes `==1.2.22`), a range keeps what it admitted from the
    fix up, and the fix is SAFE only when it stays on one minor release line
    (`bump_safety`). It wrote an open floor (`>=1.2.22`) for an exact pin
    before, which lets a resolver pick 2.0, so every bump read as UNSAFE and the
    default `aak fix --cve` applied none.

    The file is read and written without newline translation, so a CRLF
    manifest stays CRLF. A pyproject.toml change needs a re-lock to take effect,
    and the action says so. The manifest must be a regular file inside the
    project (`_write_refusal`): a link, which the rule reads through, would have
    the fix rewrite whatever it names, and a FIFO would block the read or the
    write forever. One is refused before it is read, and reported in a dry run
    too; the read takes only a regular file, and the write goes through
    `_write_inside_project`, so one put in the manifest's place in between is
    refused as well.
    """
    from agent_audit_kit.scanners import langchain_vuln, neo4j_cve

    pin, label = {
        "AAK-LANGCHAIN-001": (langchain_vuln._PATH_TRAVERSAL, "langchain-core"),
        "AAK-LANGCHAIN-003": (langchain_vuln._DESERIALIZE, "langchain-core"),
        "AAK-NEO4J-001": (neo4j_cve._PIN, "mcp-neo4j-cypher"),
    }[rule_id]
    floor = _dotted(pin.fixed)
    name = path.name.lower()
    if not (name.endswith(".txt") or name == "pyproject.toml"):
        return FixAction(rule_id, str(path), f"{path.name} is not a manifest the {label} pin reads", False)
    return _raise_all(
        FixRequest(project_root, path, rule_id, dry_run), [(pin, None, floor, "")], label,
        nothing=f"No {label} declaration admits a release below {floor}",
    )


def _fix_litellm_version(path: Path, project_root: Path, dry_run: bool) -> FixAction:
    """Bump a vulnerable litellm pin to 1.83.7 (CVE-2026-30623).

    Rewrite line-based requirements*.txt manifests in place; refuse to
    touch lockfiles or pyproject.toml because their locking semantics make
    a naive text bump unsafe. The manifest is read and written only as
    `_write_refusal` allows (see "Writing inside the scanned project").
    """
    import re as _re

    rule_id = "AAK-LITELLM-CVE-2026-30623-PIN-001"
    min_version = "1.83.7"
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    try:
        text = _read_text(path, encoding="utf-8")
    except OSError:
        return FixAction(rule_id, str(path), "Unable to read file", False)

    if path.name.endswith(".txt"):
        pin_re = _re.compile(
            r"^([^\S\n]*)(litellm)\s*" + _PIN_OPERATOR + r"[0-9][0-9a-zA-Z.\-_]*",
            _re.MULTILINE | _re.IGNORECASE,
        )
        new_text, count = pin_re.subn(rf"\1\2>={min_version}", text)
        if count == 0:
            return FixAction(rule_id, str(path), "No matching litellm pin", False)
        if new_text == text:
            # Every pin it matched already reads >=1.83.7, and the one the rule reports
            # is a form it does not match (`litellm[proxy]==1.50.0`): no change to write.
            return FixAction(rule_id, str(path), f"Nothing in {path.name} this recipe can rewrite", False)
        refused = _write_fix(path, _as_written(new_text), project_root, dry_run)
        if refused is not None:
            return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            rule_id,
            str(path),
            f"Bumped {count} litellm pin(s) to >={min_version}",
            not dry_run,
            writes=True,
        )

    return FixAction(
        rule_id,
        str(path),
        f"{path.name} is not a supported manifest for auto-bump "
        "(only requirements*.txt is line-safe to rewrite)",
        False,
    )


# A dependency floor bump that had an AUTO_PR_ALLOWLIST entry but no recipe, so
# `aak fix` silently did nothing and `suggest --auto-pr` could never reach it
# (run_fixes -> _apply_fix returned None, so it never entered `pending`).
# AAK-NEO4J-001 was the other entry; it reads through `_fix_raised_pin` now.
# rule_id -> (package-name regex, minimum version, label used in the FixAction)
_DEPENDENCY_FLOORS: dict[str, tuple[str, str, str]] = {
    # Pin floor is the highest fixed version, matching _FLOWISE_PATCHED_VERSION in
    # scanners/stdio_injection.py, so 3.1.0/3.1.1/3.1.2 stay flagged for the CVEs
    # they remain exposed to.
    "AAK-FLOWISE-001": (r"flowise(?:-components)?", "3.1.3", "flowise"),
}


def _fix_dependency_floor(path: Path, rule_id: str, project_root: Path, dry_run: bool) -> FixAction:
    """Raise a vulnerable dependency to its vendor-published fixed version.

    Same posture as ``_fix_litellm_version``: rewrite line-based
    ``requirements*.txt`` and the ``package.json`` dependency maps, and refuse
    lockfiles or poetry's ``pyproject.toml``, whose locking semantics make a naive
    text bump unsafe, and read and write the manifest only as `_write_refusal`
    allows.
    """
    name_pattern, min_version, label = _DEPENDENCY_FLOORS[rule_id]
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    try:
        text = _read_text(path, encoding="utf-8")
    except OSError:
        return FixAction(rule_id, str(path), "Unable to read file", False)

    if path.name == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return FixAction(rule_id, str(path), "package.json is not valid JSON", False)
        bumped = 0
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for dep_name in list(deps):
                if re.fullmatch(name_pattern, dep_name):
                    deps[dep_name] = f">={min_version}"
                    bumped += 1
        if bumped == 0:
            return FixAction(rule_id, str(path), f"No matching {label} dep found", False)
        refused = _write_json(path, data, project_root, dry_run=dry_run)
        if refused is not None:
            return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            rule_id,
            str(path),
            f"Bumped {bumped} {label} dep(s) to >={min_version} (package.json)",
            not dry_run,
            writes=True,
        )

    if path.name.endswith(".txt"):
        pin_re = re.compile(
            rf"^([^\S\n]*)({name_pattern})\s*{_PIN_OPERATOR}[0-9][0-9a-zA-Z.\-_]*",
            re.MULTILINE | re.IGNORECASE,
        )
        new_text, count = pin_re.subn(rf"\1\2>={min_version}", text)
        if count == 0:
            return FixAction(rule_id, str(path), f"No matching {label} pin", False)
        if new_text == text:
            return FixAction(rule_id, str(path), f"Nothing in {path.name} this recipe can rewrite", False)
        refused = _write_fix(path, _as_written(new_text), project_root, dry_run)
        if refused is not None:
            return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
        return FixAction(
            rule_id,
            str(path),
            f"Bumped {count} {label} pin(s) to >={min_version}",
            not dry_run,
            writes=True,
        )

    return FixAction(
        rule_id,
        str(path),
        f"{path.name} is not a supported manifest for auto-bump "
        "(only requirements*.txt and package.json are safe to rewrite)",
        False,
    )


# ---- Shared by the pin-table and advisory recipes ----------------------------------------

#: The manifests `raise_to_fix` reads and these recipes rewrite.
_MANIFEST_NAMES = frozenset({"pyproject.toml", "package.json"})


def _is_manifest(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".txt") or name in _MANIFEST_NAMES


def _not_a_manifest(rule_id: str, path: Path) -> FixAction:
    return FixAction(
        rule_id, str(path),
        f"{path.name} is not a manifest this recipe rewrites (requirements files, pyproject.toml and "
        "package.json); raise the declaration there, then re-lock or re-pin",
        False,
    )


def _manifest_text(path: Path, project_root: Path, rule_id: str) -> str | FixAction:
    """The manifest's whole text, read as the recipes read (a regular file inside the
    project, never through a link) and without newline translation, or the action
    that says why it was not read. A file over the size the rules read is refused,
    never cut short: a read that stopped at a cap and was written back would drop the
    file's tail."""
    from agent_audit_kit.scanners._manifest_deps import MAX_MANIFEST_BYTES

    refused = _write_refusal(path, project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    too_big = FixAction(rule_id, str(path), f"{path.name} is over 2 MB, which the rule does not read", False)
    try:
        if _planned(path) is None and path.stat().st_size > MAX_MANIFEST_BYTES:
            return too_big
        raw = _read_bytes(path)
    except OSError:
        return FixAction(rule_id, str(path), "Unable to read file", False)
    if len(raw) > MAX_MANIFEST_BYTES:
        return too_big
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return FixAction(rule_id, str(path), "Unable to read file", False)


def _raise_all(
    request: FixRequest, raises: list[tuple[Any, Any, str | None, str]], label: str, rows: tuple[Any, ...] = (),
    nothing: str = "",
) -> FixAction:
    """Apply each raise to the manifest in turn and write the result once. Nothing is
    written when any raise is refused, or when the result still has a declaration one
    of `rows` (the rule's whole pin-table rows) reports. SAFE only when every raise is.

    A raise is (the `DependencyPin`, the pin-table row that judges it or None for one
    judged by the package and fix alone, the release an exact pin is moved to or None,
    a prefix for how the action names it, such as the package). The action names what
    each rewritten declaration now admits: the release for an exact pin, the open
    floor for a range. `nothing` is what it says when no declaration needed raising."""
    from agent_audit_kit.scanners._dependency_pins import Manifest, manifest_declarations, raise_to_fix
    from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _deciding_declaration

    text = _manifest_text(request.path, request.project_root, request.rule_id)
    if isinstance(text, FixAction):
        return text
    current = text
    total = 0
    safeties: list[str] = []
    shown: list[str] = []
    for pin, row, exact, prefix in raises:
        result = raise_to_fix(request.path, current, pin, exact_release=exact, table_pin=row)
        if result.refused:
            left = "; ".join(f"line {line} {why}" if line else why for line, why in result.refused)
            return FixAction(request.rule_id, str(request.path), f"Left {request.path.name} as it is: {left}", False)
        if result.raised:
            current = result.text
            total += result.raised
            safeties.append(bump_safety(result.changes, pin.fixed))
            shown.extend(prefix + _raised_to(new, dialect, exact, pin.fixed) for _old, new, dialect in result.changes)
    if not total:
        return FixAction(request.rule_id, str(request.path),
                         nothing or f"No {label} declaration here admits an affected release", False)
    after = Manifest(request.path, current, tuple(manifest_declarations(request.path, current)))
    if any(_deciding_declaration(row, after.naming(row)) is not None for row in rows):
        return FixAction(request.rule_id, str(request.path),
                         f"Left {request.path.name} as it is: the rewritten file would still admit an affected release",
                         False)
    refused = _write_fix(request.path, current.encode("utf-8"), request.project_root, request.dry_run, mode="replace")
    if refused is not None:
        return FixAction(request.rule_id, str(request.path), f"Failed to fix: {refused}", False)
    relock = "; re-lock the project to install it" if request.path.name.lower() == "pyproject.toml" else ""
    return FixAction(
        request.rule_id, str(request.path), f"Raised {total} {label} declaration(s) to {' and '.join(dict.fromkeys(shown))}{relock}",
        not request.dry_run, writes=True, safety=SAFE if all(s == SAFE for s in safeties) else UNSAFE,
    )


def _raised_to(new: str, dialect: str, exact: str | None, fixed: Ver) -> str:
    """How an action names one rewritten declaration: the release an exact pin now
    pins, else the open floor at the fix."""
    spans = parse_range(new, dialect)
    if exact is not None and spans is not None and exact_version(spans) is not None:
        return exact
    return ">=" + _dotted(fixed)


def _dotted(version: Ver) -> str:
    return ".".join(str(n) for n in version)


# ---- The CVE pin table --------------------------------------------------------------------


def _table_rules() -> dict[str, tuple[Any, ...]]:
    """The pin-table rows of each rule a raise can fix: every row of the rule names a
    fixed release (`floor`) and needs no launch option (`requires_arg`), which no
    manifest carries."""
    from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _PINS

    rows: dict[str, list[Any]] = {}
    for row in _PINS:
        rows.setdefault(row.rule_id, []).append(row)
    return {
        rule_id: tuple(found) for rule_id, found in sorted(rows.items())
        if all(row.floor is not None and row.requires_arg is None for row in found)
    }


#: Rule id -> its pin-table rows, for every rule `_fix_table_pin` fixes.
TABLE_RULES: dict[str, tuple[Any, ...]] = _table_rules()


_RELEASE_RE = re.compile(r"v?(\d+(?:\.\d+)+)")


def _lines(row: Any) -> list[Any]:
    """A pin-table row as one row per affected release line: its main range
    (`introduced` to `floor`), then each `also` range, each with its own fix."""
    return [replace(row, also=())] + [replace(row, introduced=lo, floor=hi, also=()) for lo, hi in row.also]


def _fixed_release(row: Any, line: Any) -> str | None:
    """The release that fixes one line of a row, when the row's `fix_label` names it
    ("1.29.1, or 2.1.0 on the 2.x line"): an exact pin on that line is moved to it.
    None when the label does not name it (a floor that is no published release, such
    as one fixed only in a pre-release); the raise then writes an open floor at it,
    which is UNSAFE."""
    floor = _dotted(line.floor)
    return floor if floor in {m.group(1) for m in _RELEASE_RE.finditer(row.fix_label or "")} else None


def _fix_table_pin(request: FixRequest) -> FixAction:
    """Raise the declarations a pin-table rule reports to the fixed release of the
    line each is on: the row's main range or one of its `also` ranges."""
    from agent_audit_kit.scanners._dependency_pins import DependencyPin

    if not _is_manifest(request.path):
        return _not_a_manifest(request.rule_id, request.path)
    rows = TABLE_RULES[request.rule_id]
    raises = []
    for row in rows:
        for line in _lines(row):
            exact = _fixed_release(row, line)
            raises.append((DependencyPin(line.names, line.floor, line.ecosystem), line, exact, ""))
    return _raise_all(request, raises, rows[0].display, rows)


# ---- AAK-KNOWN-VULN-001: the advisory feed's fix ------------------------------------------

# A fixed release the recipe pins: one to three numbers and nothing after them, the
# form `parse_version` reads back without loss.
_PLAIN_RELEASE_RE = re.compile(r"\d+(?:\.\d+){0,2}")
# How many times a fix that is itself listed as affected is followed to the next fix.
_MAX_FIX_HOPS = 8
_UNLISTED = "no advisory lists it"


def _feed_fix(feed: Any, ecosystem: str, name: str, version: str) -> tuple[str | None, str]:
    """The lowest release, from the fix for `version` up, that no advisory in the feed
    lists for `name`, or (None, why)."""
    from agent_audit_kit.malicious_feed import version_order

    current = version
    for _ in range(_MAX_FIX_HOPS):
        matched = feed.match(ecosystem, name, current)
        if not matched:
            return (None, _UNLISTED) if current == version else (current, "")
        fixes: list[str] = []
        for advisory in matched:
            fixed = advisory.fix_for(current)
            if fixed is None:
                return None, f"{advisory.id} lists no fixed release above {current}"
            fixes.append(fixed)
        current = max(fixes, key=lambda v: version_order(ecosystem, v) or ())
    return None, f"the fixes for {version} are themselves listed after {_MAX_FIX_HOPS} steps"


def _fix_known_vuln(request: FixRequest) -> FixAction:
    """Raise the exactly pinned declaration an AAK-KNOWN-VULN-001 finding reports (the
    one on the finding's line) to the lowest release, from the advisory's fix up, that
    no advisory in the offline feed lists. A range is left for the user."""
    from agent_audit_kit.advisory_feed import load_feed
    from agent_audit_kit.scanners._dependency_pins import DependencyPin, manifest_declarations
    from agent_audit_kit.scanners._manifest_deps import declaration_lines
    from agent_audit_kit.scanners.malicious_releases import _REGISTRY, exact_pin

    if not _is_manifest(request.path):
        return _not_a_manifest(request.rule_id, request.path)
    text = _manifest_text(request.path, request.project_root, request.rule_id)
    if isinstance(text, FixAction):
        return text
    line = request.finding.line_number if request.finding is not None else None
    line_of = declaration_lines(request.path, text)
    chosen = [d for d in manifest_declarations(request.path, text) if line is None or line_of(d) == line]
    feed = load_feed()
    raises: list[tuple[Any, Any, str | None, str]] = []
    why: list[str] = []
    for declaration in chosen:
        ecosystem = _REGISTRY.get(declaration.ecosystem or "")
        if ecosystem is None or not feed.advisories(ecosystem, declaration.name):
            continue
        pinned = exact_pin(declaration)
        if pinned is None:
            why.append(f"`{declaration.text}` pins no single release; raise it by hand")
            continue
        fix, reason = _feed_fix(feed, ecosystem, declaration.name, pinned)
        if fix is None:
            if reason != _UNLISTED:
                why.append(f"{declaration.name} {pinned}: {reason}")
            continue
        version = parse_version(fix)
        if version is None or not _PLAIN_RELEASE_RE.fullmatch(fix):
            why.append(f"{declaration.name}'s fix {fix} is not a plain release this recipe writes")
            continue
        raises.append((DependencyPin((declaration.name,), version, declaration.ecosystem), None, fix,
                       f"{declaration.name} "))
    if not raises:
        reason = "; ".join(why) or "no exactly pinned declaration on this line is one an advisory lists"
        return FixAction(request.rule_id, str(request.path), f"Left {request.path.name} as it is: {reason}", False)
    names = ", ".join(sorted({pin.names[0] for pin, _row, _exact, _shown in raises}))
    return _raise_all(request, raises, names)


RECIPES: dict[str, Recipe] = {
    **{
        rule_id: Recipe(_fix_table_pin, PER_CHANGE,
                        "Raises the declaration the CVE pin table reports to the row's fixed release.")
        for rule_id in TABLE_RULES
    },
    **{
        rule_id: Recipe(
            lambda r: _fix_raised_pin(r.path, r.rule_id, r.project_root, r.dry_run), PER_CHANGE,
            "Moves an exact pin to the fix, and raises a range to the fix keeping its upper bound.",
        )
        for rule_id in sorted(_RAISED_PIN_RULES)
    },
    "AAK-LITELLM-CVE-2026-30623-PIN-001": Recipe(
        lambda r: _fix_litellm_version(r.path, r.project_root, r.dry_run), UNSAFE,
        "Rewrites litellm requirement lines to an open floor at 1.83.7.",
    ),
    "AAK-FLOWISE-001": Recipe(
        lambda r: _fix_dependency_floor(r.path, r.rule_id, r.project_root, r.dry_run), UNSAFE,
        "Rewrites flowise in requirements files and package.json to an open floor at 3.1.3.",
    ),
    "AAK-KNOWN-VULN-001": Recipe(
        _fix_known_vuln, PER_CHANGE,
        "Moves an exact pin to the lowest release, from the advisory's fix up, that no advisory in the feed lists.",
    ),
}
