"""Split a test run into parts that separate CI jobs run side by side.

CI's timing tests (the ones `_os_legs.reads_a_clock` marks `timing`) take about
17 minutes one at a time, and one at a time is the point: beside busy workers
they would measure the load, not the code. So `ci.yml` gives each part its own
runner instead, with `AAK_TEST_SHARD=<part>/<parts>`, and `tests/conftest.py`
keeps only the tests this module assigns to that part.

A test's part comes from a CRC-32 of its node id, so it does not depend on the
collection order or the Python version, and every test lands in exactly one
part: the parts of a run, together, are the whole run.
"""

from __future__ import annotations

import re
import zlib

#: The environment variable that names the part, as ``<part>/<parts>``.
SHARD_ENV = "AAK_TEST_SHARD"


def parse_shard(raw: str) -> tuple[int, int]:
    """``"2/3"`` as ``(2, 3)``.

    Raises:
        ValueError: for anything that is not ``<part>/<parts>`` with
            ``1 <= part <= parts``, so a mistyped value fails the run instead of
            silently running every test, or none.
    """
    found = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", raw.strip())
    if found is None or int(found.group(1)) > int(found.group(2)):
        raise ValueError(f"{SHARD_ENV}={raw!r}: expected <part>/<parts>, with 1 <= part <= parts")
    return int(found.group(1)), int(found.group(2))


def part_of(nodeid: str, parts: int) -> int:
    """The part (1 to ``parts``) the test with this node id runs in."""
    return zlib.crc32(nodeid.encode("utf-8")) % parts + 1
