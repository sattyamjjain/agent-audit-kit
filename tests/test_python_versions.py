"""Every place that names a supported Python agrees with the versions CI tests.

The classifiers claimed 3.13 while ``ci.yml`` tested 3.9 to 3.12, and from
0.6.33 to 0.6.39 the Docker image, which is what every GitHub Action user
runs, was ``python:3.15-slim``: an interpreter no CI leg ran the suite on,
reached by a Dependabot minor bump and checked only by the release smoke run.
These checks are static (no interpreter is started) and hold the classifiers,
``requires-python``, the Dockerfile's base image, both workflow matrices, the
Dependabot rule that keeps the image on its minor, and the prose that states
the range, to the ``ci.yml`` matrix.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef]

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _matrix(workflow: str) -> list[str]:
    doc = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    versions = doc["jobs"]["test"]["strategy"]["matrix"]["python-version"]
    assert isinstance(versions, list) and versions, versions
    return versions


def _pyproject() -> dict:
    with (REPO / "pyproject.toml").open("rb") as fh:
        return tomllib.load(fh)


def _image_python() -> str:
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    found = re.findall(r"^FROM python:(\d+\.\d+)-slim@sha256:[0-9a-f]{64}\b", text, re.MULTILINE)
    assert len(found) == 1, "expected one digest-pinned python:X.Y-slim base image"
    return found[0]


def test_matrix_entries_are_quoted_strings() -> None:
    """An unquoted 3.10 is the float 3.1, and setup-python would install 3.1."""
    for workflow in ("ci.yml", "release.yml"):
        for version in _matrix(workflow):
            assert isinstance(version, str), (workflow, version)
            assert re.fullmatch(r"3\.\d+", version), (workflow, version)


def test_classifiers_match_the_ci_matrix() -> None:
    classifiers = _pyproject()["project"]["classifiers"]
    claimed = {
        m.group(1)
        for c in classifiers
        if (m := re.fullmatch(r"Programming Language :: Python :: (3\.\d+)", c))
    }
    assert claimed == set(_matrix("ci.yml"))


def test_requires_python_floor_is_the_matrix_minimum() -> None:
    spec = _pyproject()["project"]["requires-python"]
    floor = re.fullmatch(r">=\s*(3\.\d+)", spec)
    assert floor, f"requires-python is {spec!r}; this test reads only a plain >= floor"
    assert floor.group(1) == min(_matrix("ci.yml"), key=_key)


def test_release_matrix_is_the_whole_ci_matrix() -> None:
    """Pull requests run the timing tests on the oldest and newest Python only
    (tests/test_ci_timing_split.py), so the tagged commit runs every version's."""
    ci, release = _matrix("ci.yml"), _matrix("release.yml")
    assert sorted(release, key=_key) == sorted(ci, key=_key)


def test_the_image_runs_a_version_ci_and_the_release_test() -> None:
    image = _image_python()
    assert image in _matrix("ci.yml")
    assert image in _matrix("release.yml")


def test_dependabot_proposes_no_new_python_minor_for_the_image() -> None:
    """A minor bump is how the image reached 3.15; it must arrive with the matrix."""
    doc = yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    docker = [u for u in doc["updates"] if u["package-ecosystem"] == "docker"]
    assert len(docker) == 1
    ignored = {
        kind
        for rule in docker[0].get("ignore", [])
        if rule.get("dependency-name") == "python"
        for kind in rule.get("update-types", [])
    }
    assert {"version-update:semver-major", "version-update:semver-minor"} <= ignored


def test_the_action_doc_names_the_image_python() -> None:
    text = (REPO / "docs" / "github-action.md").read_text(encoding="utf-8")
    named = set(re.findall(r"python:(\d+\.\d+)-slim", text))
    assert named == {_image_python()}, named


def test_claude_md_states_the_ci_matrix_range() -> None:
    ci = _matrix("ci.yml")
    want = (min(ci, key=_key), max(ci, key=_key))
    text = (REPO / "CLAUDE.md").read_text(encoding="utf-8")
    stated = re.findall(r"CI matrix (3\.\d+)[\u2013-](3\.\d+)", text)
    assert stated, "CLAUDE.md no longer says `CI matrix A-B`; update this test with the new wording"
    assert all(pair == want for pair in stated), (stated, want)


def _os_job() -> dict:
    doc = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    return doc["jobs"]["test-os"]


def _macos_job() -> dict:
    """macOS runs nightly and before every release, not on each pull request."""
    doc = yaml.safe_load((WORKFLOWS / "macos.yml").read_text(encoding="utf-8"))
    return doc["jobs"]["test-macos"]


def test_the_suite_runs_on_windows_and_macos_on_pinned_images() -> None:
    """One leg each, on a label that names its image version, as the Linux job's
    ubuntu-24.04 does: `-latest` moves under the build without a commit. Windows
    runs in ci.yml on every pull request, macOS in macos.yml."""
    labels = [*_os_job()["strategy"]["matrix"]["os"], _macos_job()["runs-on"]]
    assert sorted(label.split("-")[0] for label in labels) == ["macos", "windows"], labels
    assert all(re.fullmatch(r"(windows|macos)-\d+", label) for label in labels), labels


def test_macos_runs_nightly_and_holds_every_release() -> None:
    """Not a pull-request check, so a cron runs it, and release.yml calls it with
    the build waiting on it: no release publishes past a red macOS suite."""
    doc = yaml.safe_load((WORKFLOWS / "macos.yml").read_text(encoding="utf-8"))
    triggers = doc.get("on", doc.get(True))
    assert {"schedule", "workflow_call"} <= set(triggers), triggers
    assert "pull_request" not in triggers and "push" not in triggers, triggers
    jobs = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))["jobs"]
    callers = [key for key, job in jobs.items() if job.get("uses") == "./.github/workflows/macos.yml"]
    assert len(callers) == 1, callers
    needs = jobs["build"]["needs"]
    assert callers[0] in ([needs] if isinstance(needs, str) else needs), needs


def test_the_os_legs_run_a_python_the_linux_matrix_tests() -> None:
    for job in (_os_job(), _macos_job()):
        steps = job["steps"]
        versions = [s["with"]["python-version"] for s in steps if "setup-python" in str(s.get("uses", ""))]
        assert len(versions) == 1 and isinstance(versions[0], str), versions
        assert versions[0] in _matrix("ci.yml")
        assert versions[0] in job["name"]


def test_the_os_legs_gate_and_leave_timing_to_linux() -> None:
    """The legs fail the build (no continue-on-error), and deselect only the tests
    that bound elapsed time, the marker pyproject registers."""
    for job in (_os_job(), _macos_job()):
        assert "continue-on-error" not in job
        assert not any("continue-on-error" in step for step in job["steps"])
        pytest_runs = [s["run"] for s in job["steps"] if str(s.get("run", "")).startswith("pytest")]
        assert pytest_runs == ['pytest -q --tb=short -n auto -m "not timing"'], pytest_runs
    markers = _pyproject()["tool"]["pytest"]["ini_options"]["markers"]
    assert any(m.startswith("timing:") for m in markers), markers
