"""Every Dockerfile the repository tracks parses as BuildKit parses it.

OpenSSF Scorecard's Pinned-Dependencies check reads every tracked file named `Dockerfile*`,
test fixtures included, with BuildKit's parser, and one file that does not parse turns the whole
check into an internal error with no score. On 2026-12-09 a fixture did that:
`LABEL trailing_target=1  # aak-ignore: ...` in tests/fixtures/suppressions/inline/Dockerfile.
Docker reads `#` as a comment only at the start of a line, so BuildKit took `#` as a label with
no `=` ("can't find = in "#""), and `docker build --check` failed the same way.

BuildKit's parser is Go, so this test checks the two shapes it refuses that a hand edit can
introduce: an instruction keyword Docker does not know, and a LABEL or ENV in `key=value` form
with an argument that holds no `=`. `docker build --check -f FILE <empty dir>` is the full check.
"""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

INSTRUCTIONS = frozenset({
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL",
    "MAINTAINER", "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR",
})


def _is_dockerfile(name: str) -> bool:
    lowered = name.lower()
    if lowered.endswith(".dockerignore"):
        return False
    return lowered.startswith("dockerfile") or lowered.endswith(".dockerfile")


def _tracked_dockerfiles() -> list[Path]:
    try:
        listed = subprocess.run(
            ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True, timeout=60,
        ).stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError):
        pytest.skip("not a git checkout")
    return [REPO / name for name in listed.split("\0") if name and _is_dockerfile(Path(name).name)]


def _instructions(text: str) -> list[tuple[int, str]]:
    """(first line number, instruction) pairs, continuations joined, comment lines dropped."""
    found: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not parts:
            start = number
        if stripped.endswith("\\"):
            parts.append(stripped[:-1])
            continue
        parts.append(stripped)
        found.append((start, " ".join(parts)))
        parts = []
    if parts:
        found.append((start, " ".join(parts)))
    return found


def _faults(text: str) -> list[str]:
    faults = []
    for number, instruction in _instructions(text):
        keyword, _, args = instruction.partition(" ")
        if keyword.upper() not in INSTRUCTIONS:
            faults.append(f"line {number}: unknown instruction {keyword!r}")
            continue
        if keyword.upper() not in {"LABEL", "ENV"}:
            continue
        try:
            tokens = shlex.split(args)
        except ValueError as error:
            faults.append(f"line {number}: {error}")
            continue
        if tokens and "=" in tokens[0]:
            faults.extend(f"line {number}: {keyword} argument {token!r} has no '='"
                          for token in tokens if "=" not in token)
    return faults


def test_the_checker_refuses_what_buildkit_refused() -> None:
    assert _faults("FROM scratch\nLABEL trailing_target=1  # aak-ignore: AAK-MCP-009 approved\n")
    assert _faults("FROM scratch\nLABLE a=1\n")
    assert _faults("FROM scratch\nENV A=1 \\\n    B\n")


def test_the_checker_accepts_what_buildkit_accepts() -> None:
    assert _faults("FROM scratch\nRUN echo trailing_target  # aak-ignore: AAK-MCP-009 approved\n") == []
    assert _faults('FROM scratch\nLABEL a="x # y" b=2\nENV LEGACY value with spaces\n') == []
    assert _faults("FROM scratch\nENV A=1 \\\n    # a comment line inside a continuation\n    B=2\n") == []


def test_every_tracked_dockerfile_parses() -> None:
    files = _tracked_dockerfiles()
    assert REPO / "Dockerfile" in files
    faults = {str(path.relative_to(REPO)): _faults(path.read_text(encoding="utf-8")) for path in files}
    assert {name: found for name, found in faults.items() if found} == {}
