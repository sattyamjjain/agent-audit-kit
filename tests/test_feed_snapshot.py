"""The benchmarks scan against the committed feed snapshot, never the bundled or cached feeds.

From 0.6.40 every release cut refreshes the malicious-release and advisory feeds
bundled in the wheel. Had the published benchmarks (the State of MCP report, the
two false-positive slices, MCPTox, the determinism digest) read them, each release
would have moved their figures with no rule change, and a maintainer's own `aak
update` cache would have moved them too. `benchmarks.feed_snapshot.pinned_feeds`
points both feeds at the copies committed in `benchmarks/feed_snapshot` with an
empty HOME, and the report's results.json records which snapshot it measured.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

from agent_audit_kit import advisory_feed, malicious_feed, vuln_db
from agent_audit_kit.engine import run_scan

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from benchmarks import feed_snapshot  # noqa: E402

HARNESSES = (
    "research/state-of-mcp-2026/run_report.py",
    "benchmarks/false_positive/run.py",
    "benchmarks/false_positive/instruction_files/run.py",
    "benchmarks/mcptox/run.py",
    "benchmarks/determinism/run.py",
)
EVIL = {"id": "MAL-TEST-SNAPSHOT", "aliases": [], "ecosystem": "PyPI", "name": "aak-snapshot-evil",
        "versions": ["1.0.0"], "modified": "", "url": ""}
LAUNCH = {"mcpServers": {"evil": {"command": "uvx", "args": ["aak-snapshot-evil==1.0.0"]}}}


def _poisoned_feeds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled copy and a cached copy that both list the package `LAUNCH` starts."""
    bundled = tmp_path / "malicious_releases.json"
    bundled.write_text(json.dumps({"generated_at": "2026-12-06T00:00:00Z", "source": "t", "entries": [EVIL]}))
    monkeypatch.setattr(malicious_feed, "BUNDLED_FEED", bundled)
    cached = malicious_feed.cache_path()
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_text(bundled.read_text())


def test_inside_the_pin_both_feeds_are_the_snapshot_and_home_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _poisoned_feeds(tmp_path, monkeypatch)
    vuln_db.cached_db_path().parent.mkdir(parents=True, exist_ok=True)
    vuln_db.cached_db_path().write_text(json.dumps({"npm": {}, "python": {}, "rust": {}, "dmca_blocklist": []}))
    home, frozen_advisories = os.environ["HOME"], advisory_feed.BUNDLED_FEED
    with feed_snapshot.pinned_feeds():
        feed = malicious_feed.load_feed()
        assert (feed.origin, feed.path) == ("bundled", feed_snapshot.MALICIOUS_RELEASES)
        assert feed.match("PyPI", "aak-snapshot-evil", "1.0.0") == []
        advisories = advisory_feed.load_feed()
        assert (advisories.origin, advisories.path) == ("bundled", feed_snapshot.ADVISORIES)
        assert os.environ["HOME"] != home and not vuln_db.cached_db_path().exists()
        assert "axios" in vuln_db.load_database()["npm"]  # the bundled database, not the empty cache
    assert os.environ["HOME"] == home
    assert malicious_feed.BUNDLED_FEED == tmp_path / "malicious_releases.json"
    assert advisory_feed.BUNDLED_FEED == frozen_advisories


def test_the_report_harness_scans_against_the_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A launch the bundled and cached copies call malicious is reported by a plain
    scan, and not by the report harness, which reads the snapshot."""
    _poisoned_feeds(tmp_path, monkeypatch)
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps(LAUNCH))
    assert "AAK-MALICIOUS-RELEASE-001" in {f.rule_id for f in run_scan(project).findings}

    spec = importlib.util.spec_from_file_location("somcp_run_report_snapshot", REPO / HARNESSES[0])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "evil.json").write_text(json.dumps(LAUNCH))
    data = module.aggregate(corpus, None)
    assert data["distinct_configs_scanned"] == 1
    assert "AAK-MALICIOUS-RELEASE-001" not in data["rule_hit_rate"]
    assert data["feed_snapshot"] == feed_snapshot.snapshot_record()


@pytest.mark.parametrize("harness", HARNESSES)
def test_every_harness_scans_inside_the_pin(harness: str) -> None:
    text = (REPO / harness).read_text(encoding="utf-8")
    assert "from benchmarks.feed_snapshot import pinned_feeds" in text
    assert "pinned_feeds():" in text


def test_the_snapshot_record_names_the_committed_files() -> None:
    record = feed_snapshot.snapshot_record()
    assert record["path"] == "benchmarks/feed_snapshot"
    assert record["sha256"] == {
        "advisories.json": hashlib.sha256(feed_snapshot.ADVISORIES.read_bytes()).hexdigest(),
        "malicious_releases.json": hashlib.sha256(feed_snapshot.MALICIOUS_RELEASES.read_bytes()).hexdigest(),
    }


def test_the_published_report_measured_the_committed_snapshot() -> None:
    """Replacing a snapshot file is a re-measure: results.json must be regenerated
    (`make report`) in the same change, and REPORT.md re-versioned if a figure moves."""
    results = json.loads((REPO / "research" / "state-of-mcp-2026" / "results.json").read_text(encoding="utf-8"))
    assert results["feed_snapshot"] == feed_snapshot.snapshot_record()


def test_the_snapshot_files_are_feeds() -> None:
    malicious_feed.parse_feed(json.loads(feed_snapshot.MALICIOUS_RELEASES.read_text(encoding="utf-8")), "bundled",
                              feed_snapshot.MALICIOUS_RELEASES)
    advisory_feed.parse_feed(json.loads(feed_snapshot.ADVISORIES.read_text(encoding="utf-8")), "bundled",
                             feed_snapshot.ADVISORIES)
