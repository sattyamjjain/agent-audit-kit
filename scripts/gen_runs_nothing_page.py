#!/usr/bin/env python3
"""Regenerate, or check, the tables on docs/trust/what-runs.md.

Each table sits between a `<!-- runs-nothing:<name>:begin -->` and a
`<!-- runs-nothing:<name>:end -->` marker and is written from
`scripts/runs_nothing.py`, the tables `tests/test_runs_nothing.py` enforces: the
command lines the hostile-repository test runs, what that repository plants, the
git command line those commands may start, and, for every command, what it starts
by design (`PROCESS_USES`) and when it connects (`network_surfaces.COMMAND_NETWORK`).
The prose around them is hand-written.

Usage:
    python scripts/gen_runs_nothing_page.py            # rewrite the tables
    python scripts/gen_runs_nothing_page.py --check    # exit 1 if the page is stale

Callers: `make runs-nothing-page` / `make runs-nothing-page-check`, the `counts` job
in ci.yml, and tests/test_runs_nothing.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import difflib
import inspect
import sys
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "trust" / "what-runs.md"

sys.path.insert(0, str(Path(__file__).resolve().parent))

import network_surfaces  # noqa: E402
import runs_nothing  # noqa: E402

#: Each table: its marker name and the function that writes it.
TABLES: tuple[tuple[str, Callable[[], str]], ...] = (
    ("covered", runs_nothing.render_covered),
    ("payloads", runs_nothing.render_payloads),
    ("git", runs_nothing.render_git),
    ("commands", lambda: runs_nothing.render_commands(network_surfaces.COMMAND_NETWORK)),
)


def _between(page_text: str, name: str, table: str) -> str:
    """`page_text` with what lies between the `name` markers replaced by `table`."""
    begin, end = f"<!-- runs-nothing:{name}:begin -->", f"<!-- runs-nothing:{name}:end -->"
    start = page_text.find(begin)
    stop = page_text.find(end, start + len(begin)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise SystemExit(f"gen_runs_nothing_page: {PAGE.name} lost its {begin} ... {end} markers")
    return page_text[: start + len(begin)] + "\n" + table + "\n" + page_text[stop:]


def rendered(page_text: str) -> str:
    """`page_text` with every table between its markers rewritten from the rows."""
    for name, render in TABLES:
        page_text = _between(page_text, name, render())
    return page_text


def check(page: Path) -> int:
    """0 when the page's tables match the rows, else 1 with the first differing lines."""
    try:
        have = page.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"runs-nothing-page-check: cannot read {page}: {exc}")
        return 1
    want = rendered(have)
    if have == want:
        print(f"runs-nothing-page-check: {page.name} matches scripts/runs_nothing.py.")
        return 0
    diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), "committed", "generated",
                                     lineterm="", n=0))
    shown = [line for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
    print(f"runs-nothing-page-check: {page} differs from scripts/runs_nothing.py ({len(shown)} changed "
          "line(s)); run `make runs-nothing-page` and commit the result.")
    for line in shown[:12]:
        print(f"  {line}")
    if len(shown) > 12:
        print(f"  ... {len(shown) - 12} more")
    return 1


def write(page: Path) -> int:
    page.write_text(rendered(page.read_text(encoding="utf-8")), encoding="utf-8")
    print(f"wrote {page}")
    return 0


def main(argv: list[str] | None = None) -> int:
    doc = inspect.getdoc(sys.modules[__name__]) or ""
    parser = argparse.ArgumentParser(description=doc.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="Fail if a table is stale.")
    parser.add_argument("--path", type=Path, default=PAGE, help=f"The page to write or check (default: {PAGE}).")
    args = parser.parse_args(argv)
    return check(args.path) if args.check else write(args.path)


if __name__ == "__main__":
    raise SystemExit(main())
