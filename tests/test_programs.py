"""`_programs.find_program`: the program file AAK starts for a name comes from an
absolute PATH entry, and the git calls `_safe_git` builds start from it."""

from __future__ import annotations

import ast
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from agent_audit_kit import _safe_git, diff
from agent_audit_kit._programs import EXE_ONLY, _candidates, find_program, path_extensions

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX execute bits and PATH")


def _program(folder: Path, name: str, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / name
    target.write_text(body, encoding="utf-8")
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return target


@POSIX_ONLY
def test_the_first_absolute_entry_holding_the_name_wins(tmp_path: Path) -> None:
    first = _program(tmp_path / "a", "tool")
    _program(tmp_path / "b", "tool")
    search = os.pathsep.join([str(tmp_path / "missing"), str(tmp_path / "a"), str(tmp_path / "b")])
    assert find_program("tool", path=search) == str(first)


@POSIX_ONLY
@pytest.mark.parametrize("entry", ["", ".", "bin", "./bin"])
def test_empty_and_relative_entries_are_skipped(tmp_path: Path, monkeypatch, entry: str) -> None:
    monkeypatch.chdir(tmp_path)
    _program(tmp_path, "tool")
    _program(tmp_path / "bin", "tool")
    absolute = _program(tmp_path / "abs", "tool")
    search = os.pathsep.join([entry, str(tmp_path / "abs")])
    assert find_program("tool", path=search) == str(absolute)
    assert find_program("tool", path=entry) is None


@POSIX_ONLY
def test_a_file_without_the_execute_bit_is_not_a_program(tmp_path: Path) -> None:
    plain = tmp_path / "a" / "tool"
    plain.parent.mkdir()
    plain.write_text("x", encoding="utf-8")
    assert find_program("tool", path=str(tmp_path / "a")) is None


def test_names_with_a_separator_are_not_looked_up(tmp_path: Path) -> None:
    assert find_program(os.path.join("sub", "tool"), path=str(tmp_path)) is None


@POSIX_ONLY
def test_an_absolute_name_is_returned_when_it_runs(tmp_path: Path) -> None:
    target = _program(tmp_path, "tool")
    assert find_program(str(target)) == str(target)
    assert find_program(str(tmp_path / "absent")) is None


def test_windows_names_take_the_given_extensions() -> None:
    assert _candidates("git", True, EXE_ONLY) == ["git.exe"]
    assert _candidates("npx", True, (".com", ".exe", ".cmd")) == ["npx.com", "npx.exe", "npx.cmd"]
    assert _candidates("npx.CMD", True, (".exe", ".cmd")) == ["npx.CMD"]
    assert _candidates("git", False, EXE_ONLY) == ["git"]


def test_windows_lookup_skips_relative_entries(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "git.exe").write_bytes(b"not a program")
    (tmp_path / "abs").mkdir()
    (tmp_path / "abs" / "git.exe").write_bytes(b"not a program")
    search = os.pathsep.join(["", ".", '"' + str(tmp_path / "abs") + '"'])
    assert find_program("git", path=search, windows=True) == os.path.join(str(tmp_path / "abs"), "git.exe")
    assert find_program("git", path=os.pathsep.join(["", "."]), windows=True) is None


def test_path_extensions_reads_pathext(monkeypatch) -> None:
    monkeypatch.setenv("PATHEXT", os.pathsep.join([".COM", ".EXE", ".CMD"]))
    assert path_extensions() == (".com", ".exe", ".cmd")
    monkeypatch.delenv("PATHEXT")
    assert path_extensions() == EXE_ONLY


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_every_safe_git_argv_starts_from_an_absolute_path(tmp_path: Path) -> None:
    argv = _safe_git.safe_git_argv(tmp_path, "status")
    assert os.path.isabs(argv[0])
    assert Path(argv[0]).stem == "git"


def test_git_missing_from_path_reads_as_git_missing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(FileNotFoundError):
        _safe_git.safe_git_argv(tmp_path, "status")
    with pytest.raises(FileNotFoundError):
        _safe_git.config_programs(tmp_path)
    assert diff._changed_paths(tmp_path, "HEAD") is None


@POSIX_ONLY
@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_git_in_the_working_directory_is_not_the_git_started(tmp_path: Path, monkeypatch) -> None:
    """An empty PATH entry stands for the working directory to the shell's own lookup; a
    `git` there must not be what `scan --diff` starts."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    marker = tmp_path / "MARKER"
    _program(repo, "git", f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
    real = os.path.dirname(shutil.which("git") or "")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join(["", real, "/usr/bin", "/bin"]))
    diff.get_changed_files(repo, base_ref="HEAD")
    assert not marker.exists()


_STARTERS = frozenset({"run", "Popen", "call", "check_call", "check_output"})


def _bare_starts(tree: ast.AST) -> list[int]:
    """Lines of `subprocess.<starter>([<a string literal>, ...])` calls: a program named
    by a literal is started by its bare name."""
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute) and func.attr in _STARTERS
                and isinstance(func.value, ast.Name) and func.value.id == "subprocess"):
            continue
        first = node.args[0]
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            head = first.elts[0]
            if isinstance(head, ast.Constant) and isinstance(head.value, str):
                lines.append(node.lineno)
    return lines


def test_the_package_starts_no_program_by_a_literal_name() -> None:
    package = Path(__file__).resolve().parent.parent / "agent_audit_kit"
    found = {}
    for source in sorted(package.rglob("*.py")):
        lines = _bare_starts(ast.parse(source.read_text(encoding="utf-8"), str(source)))
        if lines:
            found[source.relative_to(package).as_posix()] = lines
    assert found == {}


def test_the_literal_name_check_sees_a_bare_start() -> None:
    assert _bare_starts(ast.parse("import subprocess\nsubprocess.run(['git', 'status'])\n")) == [2]
    assert _bare_starts(ast.parse("import subprocess\nsubprocess.run([GIT, 'status'])\n")) == []
