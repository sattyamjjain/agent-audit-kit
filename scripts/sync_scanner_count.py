#!/usr/bin/env python3
"""Single-source-of-truth for scanner-module count.

Counts the detector modules in `agent_audit_kit/scanners/` (excluding
`__init__.py` and any private `_helpers.py`-style modules) and rewrites
every place in the repo that advertises the scanner-module count:

    - README.md                       `<!-- scanner-count:total -->NN<!-- /scanner-count -->`
    - agent_audit_kit/__init__.py     `SCANNER_COUNT = NN` constant

Same posture as `sync_rule_count.py`:
    * pre-commit hook (blocks human drift)
    * .github/workflows/sync-rule-count.yml step (opens a pull request)

Why this exists: README's lead paragraph drifted from "28 scanner
modules" while the codebase grew past 50 detectors over twelve minor
revs. Procurement reviewers cite README claims; a 2x undercount looks
worse than the underlying drift.

Usage:
    python scripts/sync_scanner_count.py             # writes
    python scripts/sync_scanner_count.py --check     # exits 1 on drift
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCANNERS_DIR = REPO_ROOT / "agent_audit_kit" / "scanners"
SCANNERS_JSON = REPO_ROOT / "scanners.json"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_README_ANCHOR_RE = re.compile(
    r"(<!--\s*scanner-count:total\s*-->)(.*?)(<!--\s*/scanner-count\s*-->)",
    re.DOTALL,
)
_LEGACY_PROSE_RE = re.compile(
    r"\b\d+\s+scanner modules\b",
)
_INIT_CONSTANT_RE = re.compile(
    r"^(SCANNER_COUNT\s*[:=]\s*)\d+(.*)$",
    re.MULTILINE,
)


def build_manifest() -> list[dict[str, str]]:
    """The authoritative scanner list — what the engine actually runs.

    Derived from ``engine.scanner_manifest()`` rather than a directory listing,
    so back-compat shims (``typescript_scan`` / ``rust_scan``, which only
    re-export the registered ``*_pattern_scan`` modules) are not miscounted as
    detectors. Anyone can reproduce it with ``agent-audit-kit scanners --json``.
    """
    from agent_audit_kit.engine import scanner_manifest

    return scanner_manifest()


def scanner_module_files() -> list[str]:
    """Non-private ``*.py`` module names under ``agent_audit_kit/scanners/``."""
    directory = REPO_ROOT / "agent_audit_kit" / "scanners"
    return sorted(
        p.stem for p in directory.glob("*.py") if not p.stem.startswith("_")
    )


def unregistered_shims() -> list[str]:
    """Modules on disk that the engine does not register.

    Derived, not hardcoded: a hardcoded list is the same hand-copied number this
    repo keeps getting wrong. These are back-compat re-exports kept so old import
    paths still resolve, and counting them as detectors would inflate the
    advertised number.
    """
    from agent_audit_kit.engine import scanner_manifest

    registered = {entry["module"] for entry in scanner_manifest()}
    return [name for name in scanner_module_files() if name not in registered]


def render_manifest_json(manifest: list[dict[str, str]]) -> str:
    """Byte-deterministic ``scanners.json`` (mirrors ``rules.json``).

    Carries the shim list explicitly. ``count`` is the number of scanners the
    engine runs, which is smaller than the number of files in the directory, and
    before v0.3.86 nothing in the published artifact said why -- anyone who
    counted files got a different number and had no way to reconcile it.
    """
    shims = unregistered_shims()
    return json.dumps(
        {
            "_comment": (
                "count = scanner modules the engine registers and runs. "
                "unregistered_shims are back-compat re-exports kept so old import "
                "paths resolve; they run no detection of their own. "
                "count + len(unregistered_shims) == non-private *.py files in "
                "agent_audit_kit/scanners/, asserted by scripts/check_counts.py."
            ),
            "count": len(manifest),
            "unregistered_shims": shims,
            "scanners": manifest,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"


def count_scanners() -> int:
    """The scanner count, derived from the manifest (not a directory listing)."""
    return len(build_manifest())


def _update_manifest_json(manifest: list[dict[str, str]], *, check: bool) -> bool:
    text = render_manifest_json(manifest)
    existing = SCANNERS_JSON.read_text(encoding="utf-8") if SCANNERS_JSON.exists() else ""
    if text == existing:
        return False
    if check:
        return True
    SCANNERS_JSON.write_text(text, encoding="utf-8")
    return True


def _update_readme(count: int, *, check: bool) -> bool:
    readme = REPO_ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    original = text

    # Anchor-based rewrite (preferred — explicit + idempotent).
    def _sub_anchor(match: re.Match) -> str:
        return f"{match.group(1)}{count}{match.group(3)}"

    text = _README_ANCHOR_RE.sub(_sub_anchor, text)

    # Legacy bare-prose rewrite ("28 scanner modules") — only if no anchor
    # is present yet. After the first run, the anchor will be in place
    # and the legacy regex can no longer match.
    if "<!-- scanner-count:total -->" not in text:
        text = _LEGACY_PROSE_RE.sub(
            f"<!-- scanner-count:total -->{count}<!-- /scanner-count --> scanner modules",
            text,
            count=1,
        )

    if text == original:
        return False
    if check:
        return True
    readme.write_text(text, encoding="utf-8")
    return True


def _update_init_py(count: int, *, check: bool) -> bool:
    init = REPO_ROOT / "agent_audit_kit" / "__init__.py"
    text = init.read_text(encoding="utf-8")
    original = text
    if _INIT_CONSTANT_RE.search(text):
        text = _INIT_CONSTANT_RE.sub(rf"\g<1>{count}\g<2>", text)
    else:
        text = text.rstrip() + f"\nSCANNER_COUNT = {count}\n"
    if text == original:
        return False
    if check:
        return True
    init.write_text(text, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true",
        help="Exit 1 if any file would change (for CI / pre-commit).",
    )
    args = parser.parse_args(argv)

    manifest = build_manifest()
    count = len(manifest)
    changed_manifest = _update_manifest_json(manifest, check=args.check)
    changed_readme = _update_readme(count, check=args.check)
    changed_init = _update_init_py(count, check=args.check)
    changed = any((changed_manifest, changed_readme, changed_init))

    if args.check and changed:
        sys.stderr.write(
            f"sync_scanner_count: drift detected (scanner count = {count}). "
            "Run `python scripts/sync_scanner_count.py` and commit the result.\n"
        )
        return 1
    if changed:
        sys.stdout.write(
            f"sync_scanner_count: wrote {count} scanners into scanners.json / "
            "README / __init__.py\n"
        )
    else:
        sys.stdout.write(
            f"sync_scanner_count: clean ({count} scanners everywhere).\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
