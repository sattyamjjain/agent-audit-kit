"""Rebuild the bundled copy of CISA's Known Exploited Vulnerabilities catalog for a release.

`agent_audit_kit/data/kev.json` is the catalog AAK-KNOWN-VULN-001, -002 and -003
read beside the advisory feed when `agent-audit-kit update` has not cached a
newer one: a finding on an advisory the catalog lists is CRITICAL and names the
day CISA added it and the due date (`advisory_feed`, "Known exploited"). On 0.7.3
no rule read the catalog, and a vite 8.3.6 lockfile gave no vite finding though
CISA had listed Vite's CVE-2026-140097 on 11 Dec 2026.

What it does: one GET of `advisory_feed.KEV_URL` (about 2 MB), the slim copy
`advisory_feed.slim_kev` makes of it (per entry `cveID`, `vendorProject`,
`product`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse` and the GHSA ids
its notes name; the catalog's `catalogVersion`, `dateReleased` and `read_at`),
one entry a line so a refresh reads as a diff. `make bundled-feeds` runs it first,
because `scripts/refresh_bundled_advisories.py` then reads this file to keep every
KEV-listed record in the bundled advisory feed, and `scripts/check_bundled_feeds.py`
(`make bundled-feeds-check`, release.yml's "Bundled feeds fresh at tag") refuses a
tag more than two days after its `read_at`.

Network: CISA's catalog, through the opener the caller passes
(`refresh_bundled_kev(opener=...)`), so the tests stub it.

Usage:
    python scripts/refresh_bundled_kev.py [--dry-run] [--kev PATH]

Exit status: 0 when the file was written (or, with --dry-run, would have been),
2 when the read or the write failed (nothing written).
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, NamedTuple

# The checkout's own package, not whatever an editable install points at.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_audit_kit import advisory_feed  # noqa: E402
from agent_audit_kit.malicious_feed import FeedError  # noqa: E402


class Outcome(NamedTuple):
    """What a refresh read."""

    path: Path
    written: bool
    catalog_version: str
    date_released: str
    read_at: str
    entries: int
    with_ghsa: int
    size: int


def refresh_bundled_kev(
    target: Path = advisory_feed.BUNDLED_KEV,
    *,
    opener: Callable[..., Any] | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
) -> Outcome:
    """Read CISA's catalog and write its slim copy to `target`.

    Raises:
        advisory_feed.KevUpdateError: The read failed. Nothing was written.
        OSError: The write failed; the old file stays.
    """
    document = advisory_feed.fetch_kev(opener=opener, now=now)
    body = advisory_feed.render_kev(document)
    if not dry_run:
        advisory_feed.write_kev(document, target)
    rows = document["vulnerabilities"]
    return Outcome(target, not dry_run, document["catalogVersion"], document["dateReleased"], document["read_at"],
                   len(rows), sum(1 for row in rows if row["ghsa"]), len(body))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--kev", type=Path, default=advisory_feed.BUNDLED_KEV, help="the bundled catalog to rebuild")
    parser.add_argument("--dry-run", action="store_true", help="read and report, write nothing")
    args = parser.parse_args(argv)
    try:
        out = refresh_bundled_kev(args.kev, dry_run=args.dry_run)
    except (advisory_feed.KevUpdateError, FeedError, OSError) as exc:
        print(f"refresh failed, {args.kev} unchanged: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    state = "written" if out.written else "not written (--dry-run)"
    print(f"CISA KEV catalog {out.catalog_version}, released {out.date_released}: {out.entries:,} entries "
          f"({out.with_ghsa:,} naming a GHSA id), {out.size:,} bytes, read {out.read_at}; {out.path.name} {state}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
