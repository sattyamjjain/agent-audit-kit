#!/usr/bin/env python3
"""The one network step: download the pinned MaliciousSkillBench files into the cache, verified.

Fetches every file `manifest.json` pins from the pinned revision of the Hugging
Face dataset (read-only, no token: the dataset is public and not gated), checks
its size and SHA-256 against the pin, and only then moves it into the cache. A
file already cached with the right hash is not downloaded again. Exit 1 on any
mismatch or failed download; a mismatching download is never written.

The cache is a user cache directory outside the repository
(`$XDG_CACHE_HOME/agent-audit-kit/msb/<revision>`, or `AAK_MSB_CACHE`): the
skill texts keep their upstream terms and are never committed.

    python benchmarks/neutral/msb/fetch.py            # fetch and verify
    python benchmarks/neutral/msb/fetch.py --verify   # offline: check what is cached
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.neutral.msb import corpus  # noqa: E402

_USER_AGENT = "agent-audit-kit-benchmark"
_TIMEOUT = 300


def _download(url: str, attempts: int = 3) -> bytes:
    last: Exception | None = None
    for _ in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                body: bytes = resp.read()
                return body
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = exc
    raise RuntimeError(f"GET {url} failed: {last!r}")


def fetch(cache_dir: Path | None = None) -> int:
    failures: list[str] = []
    for name in corpus.MANIFEST["files"]:
        target = corpus.cached_path(name, cache_dir)
        if target.is_file() and not corpus.pin_problems(name, target.read_bytes()):
            print(f"{name}: already cached and verified at {target}")
            continue
        try:
            blob = _download(corpus.file_url(name))
        except RuntimeError as exc:
            failures.append(str(exc))
            continue
        problems = corpus.pin_problems(name, blob)
        if problems:
            failures.extend(problems)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        # Write beside the target and rename, so a reader never sees half a file.
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".partial-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        os.replace(tmp, target)
        print(f"{name}: fetched {len(blob)} bytes at revision {corpus.REVISION[:12]}, verified, cached at {target}")
    for msg in failures:
        print(f"  FAILED {msg}")
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify", action="store_true", help="Offline: check the cached files against the pins.")
    args = ap.parse_args()
    if args.verify:
        problems = corpus.cache_problems()
        for msg in problems:
            print(f"  {msg}")
        print("cache verified" if not problems else "cache is not filled or does not match the pins")
        return 1 if problems else 0
    return fetch()


if __name__ == "__main__":
    raise SystemExit(main())
