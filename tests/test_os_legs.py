"""The test-suite machinery the Windows and macOS CI legs rely on (`tests/_os_legs.py`).

Both parts change what runs only on those legs, so a mistake in either is
invisible on Linux: a clock reader left unmarked fails on a slow runner, a test
marked for nothing goes untested there, and a symlink refusal that caught
pytest's own temp-directory link would skip every test that takes `tmp_path`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from _os_legs import SYMLINK_SKIP_REASON, reads_a_clock, refuse_symlinks

REPO = Path(__file__).resolve().parent.parent
_CHILD = "import time; print(time.process_time())"


def _direct() -> float:
    start = time.process_time()
    return time.process_time() - start


def _helper_reads_a_clock() -> float:
    return time.perf_counter()


def _through_a_helper() -> None:
    assert _helper_reads_a_clock() >= 0


def _in_a_lambda() -> None:
    measure = lambda: time.thread_time()  # noqa: E731 - the shape under test
    assert measure() >= 0


def _in_child_code() -> None:
    subprocess.run([sys.executable, "-c", _CHILD], check=True, capture_output=True)


def _deadline_only() -> None:
    deadline = time.monotonic() + 1
    assert time.monotonic() < deadline


def _no_clock() -> None:
    assert sum(range(3)) == 3


@pytest.mark.parametrize("function, timed", [
    (_direct, True),
    (_through_a_helper, True),
    (_in_a_lambda, True),
    (_in_child_code, True),
    (_deadline_only, False),
    (_no_clock, False),
], ids=["direct", "helper", "lambda", "child", "deadline", "none"])
def test_a_test_that_reads_a_clock_is_found(function: object, timed: bool) -> None:
    assert reads_a_clock(function) is timed


def test_the_collected_suite_marks_a_known_timing_test_and_no_other() -> None:
    """Through the real hook and `-m`: the linear-time test DECISIONS.md names as
    having flaked on a slow runner is marked, and a plain test beside it is not."""
    target = "tests/test_v0_3_9_rules.py"
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-m", "timing", target],
        cwd=REPO, capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    selected = {line.split("[")[0] for line in done.stdout.splitlines() if "::" in line}
    assert f"{target}::test_deepseek_v4_many_constants_and_functions_read_in_linear_time" in selected
    assert f"{target}::test_project_deal_drift_vulnerable_fires" not in selected


def test_refused_symlinks_skip_the_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    refuse_symlinks(monkeypatch)
    with pytest.raises(pytest.skip.Exception, match=SYMLINK_SKIP_REASON):
        (tmp_path / "link").symlink_to(tmp_path)
    with pytest.raises(pytest.skip.Exception, match=SYMLINK_SKIP_REASON):
        os.symlink(tmp_path, tmp_path / "other")


def test_refused_symlinks_leave_pytest_temp_directories_working(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pytest links `<prefix>current` to each numbered directory and ignores an
    error doing it; a skip there would skip every test that takes `tmp_path`."""
    refuse_symlinks(monkeypatch)
    made = tmp_path_factory.mktemp("after-refusal")
    assert made.is_dir()
    assert not (made.parent / "after-refusalcurrent").is_symlink(), "pytest was refused its link, not skipped"
