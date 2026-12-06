#!/usr/bin/env python3
"""Regenerate, or check, the network tables on docs/trust/data-handling.md.

The table between `<!-- network-surfaces:begin -->` and
`<!-- network-surfaces:end -->` is written from `NETWORK_SURFACES` in
`scripts/network_surfaces.py`, the list the CLI reference's Network column is
written from too. The one between `<!-- playground-downloads:begin -->` and
`<!-- playground-downloads:end -->` is written from `PLAYGROUND_DOWNLOADS`, the
files the browser playground's page downloads. A procurement reviewer reads this page to learn what
AgentAuditKit sends where, so it must say what the code does:
`tests/test_trust_pages.py` fails when a module opens a connection that no row
names, and this script's `--check` fails when the page differs from the rows.

Usage:
    python scripts/gen_trust_pages.py            # rewrite the table
    python scripts/gen_trust_pages.py --check    # exit 1 if the page is stale

Callers: `make trust-pages` / `make trust-pages-check`, the `counts` job in
ci.yml, and tests/test_trust_pages.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import difflib
import inspect
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "trust" / "data-handling.md"

BEGIN = "<!-- network-surfaces:begin -->"
END = "<!-- network-surfaces:end -->"
PLAYGROUND_BEGIN = "<!-- playground-downloads:begin -->"
PLAYGROUND_END = "<!-- playground-downloads:end -->"

sys.path.insert(0, str(Path(__file__).resolve().parent))

from network_surfaces import render_playground_table, render_table  # noqa: E402


def _between(page_text: str, begin: str, end: str, table: str) -> str:
    """`page_text` with what lies between `begin` and `end` replaced by `table`."""
    start = page_text.find(begin)
    stop = page_text.find(end, start + len(begin)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise SystemExit(f"gen_trust_pages: {PAGE.name} lost its {begin} ... {end} markers")
    return page_text[: start + len(begin)] + "\n" + table + "\n" + page_text[stop:]


def rendered(page_text: str) -> str:
    """`page_text` with both tables between their markers rewritten from the rows."""
    page_text = _between(page_text, BEGIN, END, render_table())
    return _between(page_text, PLAYGROUND_BEGIN, PLAYGROUND_END, render_playground_table())


def check(page: Path) -> int:
    """0 when the page's table matches the rows, else 1 with the first differing lines."""
    try:
        have = page.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"trust-pages-check: cannot read {page}: {exc}")
        return 1
    want = rendered(have)
    if have == want:
        print(f"trust-pages-check: {page.name} matches scripts/network_surfaces.py.")
        return 0
    diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), "committed", "generated",
                                     lineterm="", n=0))
    shown = [line for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
    print(f"trust-pages-check: {page} differs from scripts/network_surfaces.py ({len(shown)} changed "
          "line(s)); run `make trust-pages` and commit the result.")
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
    parser.add_argument("--check", action="store_true", help="Fail if the table is stale.")
    parser.add_argument("--path", type=Path, default=PAGE, help=f"The page to write or check (default: {PAGE}).")
    args = parser.parse_args(argv)
    return check(args.path) if args.check else write(args.path)


if __name__ == "__main__":
    raise SystemExit(main())
