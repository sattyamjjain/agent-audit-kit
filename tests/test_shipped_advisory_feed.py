"""The advisory feed shipped in the wheel: its form, its size budget and its lane.

Every other test reads a frozen copy (`conftest._frozen_advisory_bundle`), because
each release cut rebuilds `agent_audit_kit/data/advisories.json`
(`scripts/refresh_bundled_advisories.py`). These read the shipped file, so they
assert only what holds for any refresh: never which advisories it holds, and
never its date (a date-dependent test kept 0.6.32 off PyPI).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from agent_audit_kit import advisory_feed, malicious_feed

pytestmark = pytest.mark.shipped_feeds

REPO = Path(__file__).resolve().parent.parent
SHIPPED = REPO / "agent_audit_kit" / "data" / "advisories.json"


def _script():
    spec = importlib.util.spec_from_file_location(
        "refresh_bundled_advisories", REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = _script()


def _data() -> dict:
    data: dict = json.loads(SHIPPED.read_text(encoding="utf-8"))
    return data


def test_the_marker_reads_the_shipped_file() -> None:
    assert advisory_feed.BUNDLED_FEED == SHIPPED


def test_the_shipped_file_is_a_feed_in_the_cached_form() -> None:
    data = _data()
    feed = advisory_feed.parse_feed(data, "bundled", SHIPPED)
    assert isinstance(data["entries"], list) and isinstance(data["nvd"], list) and isinstance(data["launch"], list)
    assert data["bundled_lane"] == script.LANE == "agent"
    assert malicious_feed.parse_generated_at(data["generated_at"]) is not None
    assert feed.severity_floor in ("", "HIGH")
    assert sum(len(feed.names(e)) for e in advisory_feed.ADVISORY_ECOSYSTEMS) > 0


def test_the_shipped_file_is_within_its_budget() -> None:
    assert SHIPPED.stat().st_size <= script.BUNDLED_ADVISORY_MAX_BYTES


def test_every_package_the_shipped_file_names_is_in_the_lane() -> None:
    """A package added to the file by hand must be added to `EXTRA_PACKAGES` too,
    or the next release's refresh drops it. From 0.7.4 an entry outside the agent
    lane is kept when the KEV catalog shipped beside it lists the entry (reason
    "KEV"), or NVD's record marks it with `cisaExploitAdd`, and only then."""
    data = _data()
    kev = advisory_feed.load_kev()
    assert kev.origin == "bundled" and not kev.problem

    def kept(entry: dict) -> bool:
        ids = [entry["id"], *entry.get("aliases", ())]
        return (script.bundle_lane(entry["ecosystem"], entry["name"], ids, kev) is not None
                or bool(entry.get("kev_added")))

    outside = sorted({(e["ecosystem"], e["name"], e["id"]) for e in data["entries"] + data["nvd"] if not kept(e)})
    assert outside == []


def test_the_shipped_file_is_laid_out_as_the_refresh_writes_it() -> None:
    text = SHIPPED.read_text(encoding="utf-8")
    assert script.bundled_layout(json.loads(text)).decode("utf-8") == text
