"""The tag-time gate on the feeds bundled in the wheel (`scripts/check_bundled_feeds.py`).

0.6.39 was tagged with an advisory feed generated nearly 22 days before its
release commit, so a fresh install warned on the day it shipped that its feed was
stale. From 0.6.40 the release PR refreshes both bundled feeds (`make
bundled-feeds`) and release.yml's `bundled-feeds` job refuses a tag more than 2
days after the refresh. These tests pin the gate's arithmetic (from the later of
`generated_at` and `checked_at`, against the release time it is given, never the
clock), its refusals, and where release.yml and the Makefile run it.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
RELEASE = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def _module():
    spec = importlib.util.spec_from_file_location("check_bundled_feeds", REPO / "scripts" / "check_bundled_feeds.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _module()


def _stamp(days_before: float) -> str:
    return (RELEASE - timedelta(days=days_before)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _feeds(tmp_path: Path, malicious: dict, advisories: dict) -> tuple[Path, Path]:
    """A malicious-release and an advisory feed with the given top-level keys."""
    m, a = tmp_path / "malicious_releases.json", tmp_path / "advisories.json"
    m.write_text(json.dumps({"source": "test", "entries": [], **malicious}), encoding="utf-8")
    a.write_text(json.dumps({"source": "test", "entries": [], "nvd": [], "launch": [], **advisories}), encoding="utf-8")
    return m, a


def _run(tmp_path: Path, malicious: dict, advisories: dict, *extra: str) -> int:
    m, a = _feeds(tmp_path, malicious, advisories)
    return gate.main(["--release-time", RELEASE.strftime("%Y-%m-%dT%H:%M:%SZ"), "--malicious", str(m),
                      "--advisories", str(a), *extra])


@pytest.mark.parametrize(
    "malicious, advisories, expected",
    [
        ({"generated_at": _stamp(1.9)}, {"generated_at": _stamp(1.9)}, 0),
        ({"generated_at": _stamp(2.1)}, {"generated_at": _stamp(1)}, 1),       # the malicious feed is late
        ({"generated_at": _stamp(1)}, {"generated_at": _stamp(2.1)}, 1),       # the advisory feed is late
        ({"generated_at": _stamp(5), "checked_at": _stamp(1.9)}, {"generated_at": _stamp(1)}, 0),  # checked since
        ({"generated_at": _stamp(1.9), "checked_at": _stamp(9)}, {"generated_at": _stamp(1)}, 0),  # the later wins
        ({"generated_at": _stamp(-1)}, {"generated_at": _stamp(0)}, 0),        # refreshed after the commit
        ({"generated_at": ""}, {"generated_at": _stamp(1)}, 1),                # no readable time
        ({"generated_at": "yesterday"}, {"generated_at": _stamp(1)}, 1),
        ({"generated_at": _stamp(1)}, {}, 1),
    ],
    ids=["1.9-days", "malicious-2.1", "advisories-2.1", "checked-since", "later-of-two", "ahead",
         "empty", "unreadable", "missing"],
)
def test_the_gate_measures_from_the_later_time(tmp_path: Path, malicious: dict, advisories: dict, expected: int) -> None:
    assert _run(tmp_path, malicious, advisories) == expected


def test_the_lag_is_a_flag(tmp_path: Path) -> None:
    times = ({"generated_at": _stamp(2.5)}, {"generated_at": _stamp(2.5)})
    assert _run(tmp_path, *times) == 1
    assert _run(tmp_path, *times, "--max-lag-days", "3") == 0


def test_a_line_per_feed_says_why(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, {"generated_at": _stamp(1)}, {"generated_at": _stamp(21.7)}) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "release time 2026-12-08T12:00:00Z, at most 2 days of lag"
    assert out[1].startswith("malicious-release feed: current as of ") and out[1].endswith("; ok")
    assert "advisory feed: current as of 2026-11-16T19:12:00Z, 21.7 days before the release" in out[2]
    assert "FAIL: more than 2 days older than the release; run `make bundled-feeds`" in out[2]


def test_a_feed_that_does_not_parse_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m, a = _feeds(tmp_path, {"generated_at": _stamp(1)}, {"generated_at": _stamp(1)})
    a.write_text(json.dumps({"generated_at": _stamp(1), "source": "no entries list"}), encoding="utf-8")
    assert gate.main(["--release-time", "2026-12-08T12:00:00Z", "--malicious", str(m), "--advisories", str(a)]) == 1
    assert "FAIL: does not parse (FeedError" in capsys.readouterr().out
    m.write_text("{not json", encoding="utf-8")
    assert gate.main(["--release-time", "2026-12-08T12:00:00Z", "--malicious", str(m), "--advisories", str(a)]) == 1


def test_an_unreadable_release_time_fails(tmp_path: Path) -> None:
    m, a = _feeds(tmp_path, {"generated_at": _stamp(1)}, {"generated_at": _stamp(1)})
    assert gate.main(["--release-time", "the tag", "--malicious", str(m), "--advisories", str(a)]) == 1


def test_by_default_it_reads_the_bundled_files() -> None:
    """Pointed at the shipped paths, as release.yml runs it (the verdict depends on
    the date, so only the paths are checked)."""
    from agent_audit_kit import advisory_feed, malicious_feed

    verdicts = gate.check(RELEASE)
    assert [v.path for v in verdicts] == [malicious_feed.BUNDLED_FEED, advisory_feed.BUNDLED_FEED,
                                          advisory_feed.BUNDLED_KEV]


@pytest.mark.parametrize("days_before, expected", [(1.9, 0), (2.1, 1)])
def test_the_kev_catalog_is_measured_from_its_read_at(tmp_path: Path, days_before: float, expected: int,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    """kev.json records when AAK read CISA's catalog (`read_at`), not a `generated_at`."""
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "2026.12.06", "dateReleased": "2026-12-06T18:00:00Z",
                               "read_at": _stamp(days_before), "vulnerabilities": []}), encoding="utf-8")
    assert _run(tmp_path, {"generated_at": _stamp(1)}, {"generated_at": _stamp(1)}, "--kev", str(kev)) == expected
    assert capsys.readouterr().out.splitlines()[3].startswith("KEV catalog: current as of ")


def test_a_kev_catalog_that_does_not_parse_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"read_at": _stamp(1), "vulnerabilities": []}), encoding="utf-8")  # no catalogVersion
    assert _run(tmp_path, {"generated_at": _stamp(1)}, {"generated_at": _stamp(1)}, "--kev", str(kev)) == 1
    assert "KEV catalog" in capsys.readouterr().out


# ---- where it runs -----------------------------------------------------------------------------


def _release_jobs() -> dict:
    return yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))["jobs"]


def test_release_yml_runs_the_gate_before_anything_publishes() -> None:
    jobs = _release_jobs()
    job = jobs["bundled-feeds"]
    assert job["name"] == "Bundled feeds fresh at tag"
    assert job["permissions"] == {"contents": "read"}
    [checkout] = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkout["with"]["persist-credentials"] is False
    [run] = [s["run"] for s in job["steps"] if "run" in s]
    assert 'python scripts/check_bundled_feeds.py --release-time "$(git log -1 --format=%cI)" --max-lag-days 2' in run
    for publisher in ("pypi", "build", "bundle-and-sign"):
        assert "bundled-feeds" in jobs[publisher]["needs"], publisher


def test_the_release_job_rewrites_nothing() -> None:
    """The wheel, the image and the signed bundle are the tagged bytes: the job
    checks the files and must not refresh them."""
    steps = " ".join(str(s.get("run", "")) for s in _release_jobs()["bundled-feeds"]["steps"])
    assert "refresh_bundled" not in steps and "make bundled-feeds" not in steps and " update" not in steps


def test_the_makefile_runs_the_same_check_and_the_refresh() -> None:
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    check = re.search(r"^bundled-feeds-check:\n((?:\t.*\n)+)", makefile, re.M)
    refresh = re.search(r"^bundled-feeds:\n((?:\t.*\n)+)", makefile, re.M)
    assert check and refresh
    assert "scripts/check_bundled_feeds.py" in check.group(1) and "--max-lag-days 2" in check.group(1)
    assert "git log -1 --format=%cI" in check.group(1)
    # The KEV catalog first: the advisory refresh reads it to keep every KEV-listed record.
    assert refresh.group(1).split("\n")[:3] == [
        "\tpython scripts/refresh_bundled_kev.py",
        "\tpython scripts/refresh_bundled_malicious.py --since-checked",
        "\tpython scripts/refresh_bundled_advisories.py",
    ]
