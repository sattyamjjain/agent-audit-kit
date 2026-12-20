"""CI runs the `timing` tests in parts beside the test legs, and loses none of them.

`ci.yml`'s legs run `-m "not timing"`; its `timing` job runs the timing tests on
the oldest and newest Python in parts (`AAK_TEST_SHARD`, `tests/_shards.py`), one
runner each, and "Timing tests" is the one check the ruleset requires for them.
The other versions run after merge, and `release.yml` runs all of them. These
tests fail when a change drops a version, a part, or the result check's meaning.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from _shards import parse_shard, part_of

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def _jobs(workflow: str = "ci.yml") -> dict:
    return yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]


def _runs(job: dict) -> list[str]:
    return [step["run"] for step in job["steps"] if str(step.get("run", "")).startswith("pytest")]


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


@pytest.mark.parametrize("raw", ["1/2", "2/2", "3/7", " 1/1 "])
def test_a_part_is_read_from_part_slash_parts(raw: str) -> None:
    part, parts = parse_shard(raw)
    assert 1 <= part <= parts


@pytest.mark.parametrize("raw", ["0/2", "3/2", "1/0", "2", "1-2", "a/b", "", "1/2/3"])
def test_a_mistyped_part_is_refused_rather_than_running_all_or_none(raw: str) -> None:
    with pytest.raises(ValueError, match="AAK_TEST_SHARD"):
        parse_shard(raw)


@pytest.mark.parametrize(("nodeid", "of_two", "of_three"), [
    ("tests/test_stalls_line_lookups.py::test_a_crafted_file_scans_in_linear_time[deno-launches]", 2, 3),
    ("tests/test_shell_tokens.py::test_a", 1, 2),
    ("tests/test_x.py::test_y[1]", 2, 2),
])
def test_a_test_gets_the_same_part_on_every_runner(nodeid: str, of_two: int, of_three: int) -> None:
    """Each part runs in its own process on its own runner, so the split must not
    depend on anything that differs between them: Python's `hash()` of a string
    changes with every process, and a split on it would drop and repeat tests."""
    assert (part_of(nodeid, 2), part_of(nodeid, 3)) == (of_two, of_three)


def test_every_part_gets_tests() -> None:
    ids = [f"tests/test_x.py::test_{n}[case-{n * 7}]" for n in range(500)]
    for parts in (1, 2, 3, 5):
        assert {part_of(nodeid, parts) for nodeid in ids} == set(range(1, parts + 1)), parts


def test_the_legs_leave_the_timing_tests_to_the_timing_jobs() -> None:
    jobs = _jobs()
    assert _runs(jobs["test"]) == ['pytest -v --tb=short -n auto -m "not timing" $COVERAGE_ARGS']
    for key in ("timing", "timing-after-merge"):
        assert _runs(jobs[key]) == ["pytest -v --tb=short -m timing"], key


def test_the_parts_named_in_the_matrix_are_the_parts_the_tests_are_split_into() -> None:
    job = _jobs()["timing"]
    parts = job["strategy"]["matrix"]["part"]
    shard = next(step["env"]["AAK_TEST_SHARD"] for step in job["steps"] if "AAK_TEST_SHARD" in step.get("env", {}))
    found = re.fullmatch(r"\$\{\{ matrix\.part \}\}/(\d+)", shard)
    assert found, shard
    assert parts == list(range(1, int(found.group(1)) + 1)), (parts, shard)
    assert f"of {found.group(1)})" in job["name"], job["name"]
    assert job["strategy"]["fail-fast"] is False


def test_every_version_runs_the_timing_tests_on_pull_requests_after_merge_and_before_a_release() -> None:
    jobs = _jobs()
    legs = jobs["test"]["strategy"]["matrix"]["python-version"]
    on_prs = jobs["timing"]["strategy"]["matrix"]["python-version"]
    after_merge = jobs["timing-after-merge"]["strategy"]["matrix"]["python-version"]
    assert "if" not in jobs["timing"], "the pull-request part must run on every pull request"
    assert jobs["timing-after-merge"]["if"] == "github.event_name == 'push'"
    assert {min(legs, key=_key), max(legs, key=_key)} <= set(on_prs), on_prs
    assert sorted(on_prs + after_merge, key=_key) == sorted(legs, key=_key)
    release = _jobs("release.yml")["test"]
    assert sorted(release["strategy"]["matrix"]["python-version"], key=_key) == sorted(legs, key=_key)
    assert "pytest -v --tb=short -m timing" in _runs(release)


def test_the_required_timing_check_fails_unless_every_part_passed() -> None:
    job = _jobs()["timing-result"]
    assert job["name"] == "Timing tests"
    # `!cancelled()` still runs when a part fails, so a failed part fails this
    # check; `always()` also ran it after a cancel and held up the newer run.
    assert job["needs"] == "timing" and job["if"] == "${{ !cancelled() }}"
    (step,) = job["steps"]
    assert step["env"] == {"RESULT": "${{ needs.timing.result }}"}
    assert step["run"] == 'test "$RESULT" = success'


def test_the_reports_job_runs_what_left_the_312_leg() -> None:
    job = _jobs()["reports"]
    assert "if" not in job
    runs = [str(step.get("run", "")) for step in job["steps"]]
    assert any("--format sarif" in run for run in runs)
    assert any("--owasp-report" in run for run in runs)
    assert "agent-audit-kit score ." in runs
    proxy = next(step for step in job["steps"] if "test_proxy_stdio_real_client.py" in str(step.get("run", "")))
    assert proxy["env"] == {"AAK_TEST_TS_CLIENT": "required"}
