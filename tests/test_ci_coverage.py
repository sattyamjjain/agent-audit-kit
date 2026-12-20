"""One CI leg measures line coverage of `agent_audit_kit/`.

CI ran the tests without coverage, so nothing showed code that no test reaches.
Every leg runs the same tests, so one leg measures: 3.13, the newest the matrix
runs. It measures through `sys.monitoring` (`COVERAGE_CORE=sysmon`), which on 734
tests cost about 3% of the run's time, where tracing every line and branch
(coverage.py's `ctrace` core) cost about 45%. Before Python 3.14, `sys.monitoring`
cannot measure branches, and asking for them falls back to the slow core, so
neither the command nor pyproject.toml asks for them.

`fail_under` in pyproject.toml fails that leg when line coverage drops below a
floor set half a point under the first CI measurement.

The flags go through `COVERAGE_ARGS`, which only that leg's own `pytest` command
reads, and not `PYTEST_ADDOPTS`, which the child `pytest` that
tests/test_os_legs.py starts would inherit. The data file goes under the runner's
temp directory, so no test that walks the checkout meets it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - the 3.9 and 3.10 legs
    import tomli as tomllib

REPO = Path(__file__).resolve().parent.parent
CI = REPO / ".github" / "workflows" / "ci.yml"


def _run_tests_step() -> dict:
    steps = yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]["test"]["steps"]
    return next(step for step in steps if step.get("name") == "Run tests")


def test_one_leg_measures_line_coverage() -> None:
    step = _run_tests_step()
    assert step["run"] == 'pytest -v --tb=short -n auto -m "not timing" $COVERAGE_ARGS'
    flags = step["env"]["COVERAGE_ARGS"]
    assert flags.startswith("${{ matrix.python-version == '3.13' && '") and flags.endswith("' || '' }}")
    for flag in ("--cov=agent_audit_kit", "--cov-report=term:skip-covered"):
        assert flag in flags, flag
    assert step["env"]["COVERAGE_FILE"] == "${{ runner.temp }}/.coverage"
    assert "PYTEST_ADDOPTS" not in step["env"]


def test_coverage_stays_on_the_fast_core() -> None:
    step = _run_tests_step()
    assert step["env"]["COVERAGE_CORE"] == "sysmon"
    assert "--cov-branch" not in step["env"]["COVERAGE_ARGS"]
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["coverage"]
    assert config["run"]["source"] == ["agent_audit_kit"]
    assert not config["run"].get("branch", False)


def test_a_floor_fails_the_leg_below_it() -> None:
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["coverage"]
    floor = config["report"]["fail_under"]
    assert isinstance(floor, (int, float)) and 90 <= floor < 100, floor
