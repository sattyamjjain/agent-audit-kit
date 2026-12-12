"""Fail when a feed bundled in the wheel is more than N days older than the release.

A fresh install, and every GitHub Action run with `update-feeds: 'false'`, scans
against the malicious-release and advisory feeds bundled in the wheel
(`agent_audit_kit/data/malicious_releases.json` and `advisories.json`). Through
0.6.39 nothing tied either file to a release: 0.6.39 was tagged on 2026-12-05
with an advisory feed generated on 2026-11-14, so every offline scan of the
newest release warned that its feed was 22 days old, on the day it shipped.

From 0.6.40 the release cut refreshes both files in the release PR (`make
bundled-feeds`), and `release.yml`'s `bundled-feeds` job runs this script on the
tagged commit before anything publishes. Offline: it reads the two files and
compares the time each is current as of (`malicious_feed.checked_since`, the
later of `generated_at` and the malicious feed's `checked_at`) with
`--release-time`, the tagged commit's date in release.yml. It also checks that
each file parses as the feed a scan reads, since a scan of an unreadable bundled
feed checks nothing against it. From 0.7.4 it checks a third file the same way,
`agent_audit_kit/data/kev.json`, the copy of CISA's Known Exploited
Vulnerabilities catalog (`scripts/refresh_bundled_kev.py`), by its `read_at`:
CISA adds entries every week, and an old copy leaves a newly listed flaw at its
own severity.

Usage:
    python scripts/check_bundled_feeds.py --release-time 2026-12-08T10:00:00Z [--max-lag-days 2]

Exit status: 0 when every feed parses and is at most `--max-lag-days` older than
the release time; 1 when one is older, has no readable time, or does not parse,
or the release time cannot be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

# The checkout's own package (the release job installs nothing; the modules read
# below import only the standard library).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_audit_kit import advisory_feed, malicious_feed  # noqa: E402

DEFAULT_MAX_LAG_DAYS = 2.0
_SECONDS_PER_DAY = 86400.0


class Verdict(NamedTuple):
    """What the check found for one bundled feed."""

    name: str
    path: Path
    current_as_of: datetime | None
    lag_days: float | None
    problem: str  # "" when the feed passes

    def line(self) -> str:
        when = f"{self.current_as_of:%Y-%m-%dT%H:%M:%SZ}" if self.current_as_of is not None else "unknown"
        lag = f"{self.lag_days:.1f} days before the release" if self.lag_days is not None else "lag unknown"
        status = "ok" if not self.problem else f"FAIL: {self.problem}"
        return f"{self.name}: current as of {when}, {lag} ({self.path.name}); {status}"


def _check(name: str, path: Path, parse: str, release: datetime, max_lag_days: float) -> Verdict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if parse == "malicious":
            malicious_feed.parse_feed(data, "bundled", path)
        elif parse == "kev":
            advisory_feed.parse_kev(data, "bundled", path)
        else:
            advisory_feed.parse_feed(data, "bundled", path)
    except (OSError, ValueError) as exc:
        return Verdict(name, path, None, None, f"does not parse ({type(exc).__name__}: {exc})")
    if parse == "kev":
        summary = {"generatedAt": str(data.get("read_at") or "")}
    else:
        summary = {"generatedAt": str(data.get("generated_at") or ""), "checkedAt": str(data.get("checked_at") or "")}
    when = malicious_feed.checked_since(summary)
    if when is None:
        return Verdict(name, path, None, None, "no readable generated_at or checked_at")
    lag = max(0.0, (release - when).total_seconds() / _SECONDS_PER_DAY)
    if lag > max_lag_days:
        return Verdict(name, path, when, lag, f"more than {max_lag_days:g} days older than the release; "
                       "run `make bundled-feeds` in a release PR and tag its merge")
    return Verdict(name, path, when, lag, "")


def check(release: datetime, max_lag_days: float = DEFAULT_MAX_LAG_DAYS,
          malicious: Path | None = None, advisories: Path | None = None, kev: Path | None = None) -> list[Verdict]:
    """A verdict for each bundled feed, the malicious-release feed first, the KEV catalog last."""
    return [
        _check("malicious-release feed", malicious or malicious_feed.BUNDLED_FEED, "malicious", release, max_lag_days),
        _check("advisory feed", advisories or advisory_feed.BUNDLED_FEED, "advisory", release, max_lag_days),
        _check("KEV catalog", kev or advisory_feed.BUNDLED_KEV, "kev", release, max_lag_days),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--release-time", required=True,
                        help="the release's time, ISO 8601 (release.yml passes the tagged commit's date)")
    parser.add_argument("--max-lag-days", type=float, default=DEFAULT_MAX_LAG_DAYS,
                        help=f"the most days a feed may be older than the release (default {DEFAULT_MAX_LAG_DAYS:g})")
    parser.add_argument("--malicious", type=Path, default=None, help="the malicious-release feed (default: the bundled one)")
    parser.add_argument("--advisories", type=Path, default=None, help="the advisory feed (default: the bundled one)")
    parser.add_argument("--kev", type=Path, default=None, help="the KEV catalog (default: the bundled one)")
    args = parser.parse_args(argv)
    if args.max_lag_days < 0:
        parser.error("--max-lag-days must be 0 or more")
    release = malicious_feed.parse_generated_at(args.release_time)
    if release is None:
        print(f"cannot read --release-time {args.release_time!r} as an ISO 8601 time", file=sys.stderr)
        return 1
    verdicts = check(release, args.max_lag_days, args.malicious, args.advisories, args.kev)
    print(f"release time {release:%Y-%m-%dT%H:%M:%SZ}, at most {args.max_lag_days:g} days of lag")
    for verdict in verdicts:
        print(verdict.line())
    return 1 if any(v.problem for v in verdicts) else 0


if __name__ == "__main__":
    sys.exit(main())
