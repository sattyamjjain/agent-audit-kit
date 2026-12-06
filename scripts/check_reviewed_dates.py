#!/usr/bin/env python3
"""Fail when a page whose claims go stale with time was reviewed too long ago.

docs/comparisons.md describes other projects: their licences, what they scan,
whether they need an account. Those facts change without a commit here: by
2026-12-06 the page, last reviewed 2026-09-16, listed the VS Code extension
among AAK's published channels (it is built from source only) and missed a
competitor's runtime hooks. Each page listed in
`REVIEWED_PAGES` states its review day as `**Reviewed YYYY-MM-DD.**`; this check
fails once that day is more than the page's limit in days behind today.

It is a calendar check, so it runs only on the weekly cron of link-check.yml
(and on a manual dispatch), never on a pull request or a tag: an unrelated PR
must not turn red because a date passed. tests/test_reviewed_dates.py checks the
part that does not depend on the day: every listed page carries a parseable
review date, and every "Reviewed" date on the page agrees with it.

Usage:
    python scripts/check_reviewed_dates.py --check                     # against today (UTC)
    python scripts/check_reviewed_dates.py --check --today 2027-03-10  # against a fixed day
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

#: Page (relative to the repo root) -> how many days a review stays current.
REVIEWED_PAGES: dict[str, int] = {"docs/comparisons.md": 90}

#: The stated review day: bold, on its own sentence.
REVIEWED_RE = re.compile(r"\*\*Reviewed (\d{4}-\d{2}-\d{2})\.\*\*")
#: Every other "Reviewed <date>" on the page, which must agree with it.
ANY_REVIEWED_RE = re.compile(r"\bReviewed (\d{4}-\d{2}-\d{2})\b")


def review_date(text: str) -> tuple[dt.date | None, list[str]]:
    """The page's review day, and every problem that stops it being one clear date."""
    stated = REVIEWED_RE.findall(text)
    if not stated:
        return None, ["no `**Reviewed YYYY-MM-DD.**` line"]
    problems: list[str] = []
    dates: set[dt.date] = set()
    for raw in ANY_REVIEWED_RE.findall(text):
        try:
            dates.add(dt.date.fromisoformat(raw))
        except ValueError:
            problems.append(f"`Reviewed {raw}` is not a calendar date")
    if len(dates) > 1:
        problems.append("the page states more than one review date: "
                        + ", ".join(sorted(d.isoformat() for d in dates)))
    if problems or not dates:
        return None, problems or ["no parseable review date"]
    return dates.pop(), []


def check(today: dt.date, root: Path = REPO_ROOT) -> int:
    failures = 0
    for rel, limit in REVIEWED_PAGES.items():
        page = root / rel
        try:
            text = page.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"reviewed-dates: cannot read {rel}: {exc}")
            failures += 1
            continue
        reviewed, problems = review_date(text)
        if reviewed is None:
            print(f"reviewed-dates: {rel}: " + "; ".join(problems))
            failures += 1
            continue
        age = (today - reviewed).days
        if age > limit:
            print(f"reviewed-dates: {rel} was last reviewed {reviewed.isoformat()}, {age} days before "
                  f"{today.isoformat()} (limit {limit}). Re-check every claim it makes about other "
                  "projects, then set its Reviewed date to the day you did.")
            failures += 1
        else:
            print(f"reviewed-dates: {rel} reviewed {reviewed.isoformat()}, {age} of {limit} days.")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="Exit 1 when a page is past its limit.")
    parser.add_argument("--today", type=dt.date.fromisoformat, default=None,
                        help="Compare against this day (YYYY-MM-DD) instead of today in UTC.")
    args = parser.parse_args(argv)
    today = args.today or dt.datetime.now(dt.timezone.utc).date()
    status = check(today)
    return status if args.check else 0


if __name__ == "__main__":
    sys.exit(main())
