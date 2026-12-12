"""The feed snapshot every published benchmark scans against.

A scan judges launches and lockfiles against two offline feeds: the
malicious-release feed (`agent_audit_kit/data/malicious_releases.json`) and the
advisory feed (`agent_audit_kit/data/advisories.json`), or the copies `aak
update` caches under `~/.agent-audit-kit/`, which win. From 0.6.40 each release
cut refreshes the bundled pair (`make bundled-feeds`). Had the harnesses read
them, every release would have moved the published figures (the State of MCP
report, the two false-positive slices, MCPTox, the determinism digest) for a
reason unrelated to any rule, and a maintainer who had run `aak update` would
have measured a different feed than CI.

So the harnesses scan inside `pinned_feeds()`: both bundled paths point at the
copies committed here, and HOME is an empty directory, so no cached feed or
vulnerability database is read. The copies are the bundled files as of
2026-12-06 (agent-audit-kit 0.6.39, the base of the change that pinned them).
Replacing one is a deliberate re-measure: re-run every harness, and the State of
MCP report takes a new version if a figure moves. The snapshot predates AAK's
reading of CISA's Known Exploited Vulnerabilities catalog (0.7.4), which marks a
listed advisory CRITICAL and which each release cut refreshes too, so the harnesses
read `kev.json` here, a catalog with no entries: it marks nothing and files no note,
and the figures stay as they were measured. It is not in `snapshot_record()`, which
names the two feeds the published results were measured against. The report's results.json
records both SHA-256 values (`snapshot_record()`), so the snapshot it measured is
part of the result.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SNAPSHOT_DIR = Path(__file__).resolve().parent
MALICIOUS_RELEASES = SNAPSHOT_DIR / "malicious_releases.json"
ADVISORIES = SNAPSHOT_DIR / "advisories.json"
#: An empty KEV catalog: the snapshot predates AAK reading CISA's (see the module docstring).
KEV = SNAPSHOT_DIR / "kev.json"
#: Environment variables that place AAK's cache outside HOME or name the user's.
_HOME_VARIABLES = ("HOME", "USERPROFILE", "AAK_HOME")


def snapshot_record() -> dict[str, Any]:
    """The snapshot a run measured, for a results file: its path in the repository
    and each file's SHA-256."""
    return {
        "path": "benchmarks/feed_snapshot",
        "sha256": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (ADVISORIES, MALICIOUS_RELEASES)
        },
    }


@contextmanager
def pinned_feeds() -> Iterator[None]:
    """Scan against the committed snapshot, with an empty HOME, then restore.

    Patches the two modules' `BUNDLED_FEED`, points HOME (USERPROFILE on Windows)
    at a fresh empty directory and unsets AAK_HOME, so every cache path
    (`paths.aak_home()`, read at call time) names a file that does not exist.
    Everything is put back on exit, so a test that runs a harness keeps its own
    fixtures.
    """
    from agent_audit_kit import advisory_feed, malicious_feed

    home = Path(tempfile.mkdtemp(prefix="aak-bench-home-"))
    saved_env = {name: os.environ.get(name) for name in _HOME_VARIABLES}
    saved = (malicious_feed.BUNDLED_FEED, advisory_feed.BUNDLED_FEED, advisory_feed.BUNDLED_KEV)
    try:
        os.environ["HOME"] = str(home)
        os.environ["USERPROFILE"] = str(home)
        os.environ.pop("AAK_HOME", None)
        malicious_feed.BUNDLED_FEED = MALICIOUS_RELEASES
        advisory_feed.BUNDLED_FEED = ADVISORIES
        advisory_feed.BUNDLED_KEV = KEV
        yield
    finally:
        malicious_feed.BUNDLED_FEED, advisory_feed.BUNDLED_FEED, advisory_feed.BUNDLED_KEV = saved
        for name, value in saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        shutil.rmtree(home, ignore_errors=True)


__all__ = ["ADVISORIES", "KEV", "MALICIOUS_RELEASES", "SNAPSHOT_DIR", "pinned_feeds", "snapshot_record"]
