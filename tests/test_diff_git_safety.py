"""`aak scan --diff`, `aak suggest --auto-pr` and the evidence bundle run git on a tree
they did not choose, and the tree's git configuration chooses no program for them.

Each test plants, in a real repository, a program that writes a marker file: a
`core.fsmonitor` command, a clean filter an attributes line applies, a diff driver's
`textconv`, `diff.external`, a submodule's own clean filter. A control run of plain git
writes the marker, so the setup would have run it; AAK's own git calls must not, and
must list the same changed files as they do with nothing planted.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_audit_kit import autopr, evidence
from agent_audit_kit._safe_git import filter_drivers, git_program, git_subcommand, safe_git_argv, safe_git_env
from agent_audit_kit.diff import _changed_paths, filter_by_diff
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, ScanResult, Severity

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
    pytest.mark.skipif(os.name == "nt", reason="the planted commands are POSIX shell"),
]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


@pytest.fixture(autouse=True)
def _isolated_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "gitconfig").write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "xdg"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")


def _repo(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "t")
    _git(root, "config", "commit.gpgsign", "false")
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(body, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    return root.resolve()


def _stale(path: Path) -> None:
    """Move the file's mtime so its index entry looks stale and git re-reads it, which is
    when a clean filter runs."""
    stat = path.stat()
    os.utime(path, (stat.st_atime + 7, stat.st_mtime + 7))


def _plant(repo: Path, markers: Path) -> None:
    """A fsmonitor command and a clean filter, each writing its marker."""
    _git(repo, "config", "core.fsmonitor", f"touch {markers}/fsmonitor; false")
    _git(repo, "config", "filter.x.clean", f"touch {markers}/clean; cat")
    _git(repo, "config", "filter.x.required", "true")


def _unplant(repo: Path) -> None:
    _git(repo, "config", "--unset", "core.fsmonitor")
    _git(repo, "config", "--remove-section", "filter.x")


@pytest.fixture()
def planted(tmp_path: Path) -> tuple[Path, Path]:
    markers = tmp_path / "markers"
    markers.mkdir()
    repo = _repo(tmp_path / "repo", {
        ".gitattributes": "*.txt filter=x\n",
        "f.txt": "same\n",
        "b.json": "{}\n",
        "keep.json": "{}\n",
    })
    _plant(repo, markers)
    (repo / "b.json").write_text('{"changed": true}\n', encoding="utf-8")
    (repo / "new.json").write_text("{}\n", encoding="utf-8")
    _stale(repo / "f.txt")
    return repo, markers


def _markers(markers: Path) -> list[str]:
    return sorted(p.name for p in markers.iterdir())


def test_plain_git_runs_the_planted_programs(planted: tuple[Path, Path]) -> None:
    """The control: without AAK's argv, `git status` runs both."""
    repo, markers = planted
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, check=False)
    assert _markers(markers) == ["clean", "fsmonitor"]


def test_scan_diff_runs_nothing_and_lists_the_same_files(planted: tuple[Path, Path]) -> None:
    repo, markers = planted
    changed = _changed_paths(repo, "HEAD")
    assert _markers(markers) == []
    assert changed == {"b.json", "new.json"}
    _unplant(repo)
    assert _changed_paths(repo, "HEAD") == changed


def test_filter_by_diff_runs_nothing(planted: tuple[Path, Path]) -> None:
    repo, markers = planted
    findings = [
        Finding(rule_id="AAK-TEST-001", title="t", description="d", severity=Severity.HIGH,
                category=Category.MCP_CONFIG, file_path=name)
        for name in ("b.json", "keep.json", "f.txt", "new.json")
    ]
    kept = filter_by_diff(ScanResult(findings=findings), repo, "HEAD")
    assert _markers(markers) == []
    assert sorted(f.file_path for f in kept.findings) == ["b.json", "new.json"]


def test_scan_diff_keeps_no_git_config_finding(planted: tuple[Path, Path]) -> None:
    """AAK-GIT-CONFIG-EXEC-001's limitation: git never lists its own directory as changed,
    so `--diff` drops the finding on the planted config, and runs nothing finding that out."""
    repo, markers = planted
    result = run_scan(project_root=repo, rules=["AAK-GIT-CONFIG-EXEC-001"])
    assert sorted(f.file_path for f in result.findings) == [".git/config", ".git/config"]
    assert filter_by_diff(result, repo, "HEAD").findings == []
    assert _markers(markers) == []


def test_auto_pr_status_listings_run_nothing(planted: tuple[Path, Path]) -> None:
    repo, markers = planted
    listing = autopr._run(["git", "status", "--porcelain"], repo)
    ignored = autopr._ignored_entries(repo)
    changed = autopr._run(["git", "diff", "--name-only", "HEAD"], repo)
    assert _markers(markers) == []
    _unplant(repo)
    assert autopr._run(["git", "status", "--porcelain"], repo) == listing
    assert autopr._ignored_entries(repo) == ignored
    assert autopr._run(["git", "diff", "--name-only", "HEAD"], repo) == changed


def test_auto_pr_writes_keep_the_filters_and_turn_fsmonitor_off(planted: tuple[Path, Path]) -> None:
    """`git add` must run a clean filter (git-crypt's would encrypt); it still runs no
    fsmonitor command."""
    repo, markers = planted
    (repo / "f.txt").write_text("edited\n", encoding="utf-8")
    autopr._run(["git", "add", "-A"], repo, writes=True)
    assert _markers(markers) == ["clean"]


def test_evidence_git_state_runs_nothing(planted: tuple[Path, Path]) -> None:
    repo, markers = planted
    state = evidence.git_state(repo)
    assert _markers(markers) == []
    assert state is not None and state["dirty"] is True


def test_a_read_runs_no_hook(planted: tuple[Path, Path]) -> None:
    """`git diff` rewrites the index even under GIT_OPTIONAL_LOCKS=0, and a written
    index runs the `post-index-change` hook."""
    repo, markers = planted
    _unplant(repo)
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.write_text(f"#!/bin/sh\ntouch {markers}/hook\n", encoding="utf-8")
    hook.chmod(0o755)
    subprocess.run(["git", "diff", "--name-only", "HEAD"], cwd=repo, capture_output=True, check=False)
    assert _markers(markers) == ["hook"]
    (markers / "hook").unlink()
    _stale(repo / "f.txt")
    assert _changed_paths(repo, "HEAD") == {"b.json", "new.json"}
    autopr._run(["git", "status", "--porcelain"], repo)
    autopr._run(["git", "diff", "--name-only", "HEAD"], repo)
    evidence.git_state(repo)
    assert _markers(markers) == []


def test_textconv_and_external_diff_are_not_run(tmp_path: Path) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    repo = _repo(tmp_path / "repo", {".gitattributes": "*.bin diff=y\n", "a.bin": "one\n", "c.txt": "one\n"})
    _git(repo, "config", "diff.y.textconv", f"sh -c 'touch {markers}/textconv; cat \"$1\"' -")
    (repo / "a.bin").write_text("two\n", encoding="utf-8")
    subprocess.run(["git", "diff"], cwd=repo, capture_output=True, check=False)
    assert _markers(markers) == ["textconv"]
    (markers / "textconv").unlink()
    run = subprocess.run(safe_git_argv(repo, "diff"), cwd=repo, env=safe_git_env(), capture_output=True, text=True)
    assert run.returncode == 0 and "+two" in run.stdout
    _git(repo, "config", "diff.external", f"sh -c 'touch {markers}/external'")
    run = subprocess.run(safe_git_argv(repo, "diff"), cwd=repo, env=safe_git_env(), capture_output=True, text=True)
    assert run.returncode == 0 and "+two" in run.stdout
    assert _markers(markers) == []


def test_empty_filter_commands_make_git_skip_a_required_filter(tmp_path: Path) -> None:
    """git-config(1) allows an empty value; git then runs no filter, and `required=false`
    keeps a required filter git skipped from failing the command."""
    markers = tmp_path / "markers"
    markers.mkdir()
    repo = _repo(tmp_path / "repo", {".gitattributes": "* filter=x\n", "f.txt": "same\n"})
    _git(repo, "config", "filter.x.process", f"sh -c 'touch {markers}/process'")
    _git(repo, "config", "filter.x.required", "true")
    (repo / "f.txt").write_text("edited\n", encoding="utf-8")
    argv = safe_git_argv(repo, "add", "f.txt")
    assert ["-c", "filter.x.process="] == argv[argv.index("filter.x.process=") - 1:argv.index("filter.x.process=") + 1]
    run = subprocess.run(argv, cwd=repo, env=safe_git_env(), capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert _markers(markers) == []
    # Without `required=false` the skipped required filter fails the command.
    index = argv.index("filter.x.required=false")
    failing = argv[:index - 1] + argv[index + 1:]
    (repo / "f.txt").write_text("again\n", encoding="utf-8")
    run = subprocess.run(failing, cwd=repo, env=safe_git_env(), capture_output=True, text=True)
    assert run.returncode != 0 and "filter" in run.stderr


def test_driver_name_holding_an_equals_sign_is_emptied(tmp_path: Path) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    repo = _repo(tmp_path / "repo", {".gitattributes": "*.txt filter=a=b\n", "f.txt": "same\n"})
    _git(repo, "config", "filter.a=b.clean", f"touch {markers}/clean; cat")
    assert filter_drivers(repo) == ["a=b"]
    _stale(repo / "f.txt")
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, check=False)
    assert _markers(markers) == ["clean"]
    (markers / "clean").unlink()
    _stale(repo / "f.txt")
    argv = safe_git_argv(repo, "status", "--porcelain")
    assert "--config-env=filter.a=b.clean=AAK_SAFE_GIT_EMPTY" in argv
    run = subprocess.run(argv, cwd=repo, env=safe_git_env(), capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert _markers(markers) == []


def test_driver_name_holding_a_dot_is_emptied_whole(tmp_path: Path) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    repo = _repo(tmp_path / "repo", {".gitattributes": "*.txt filter=v1.2\n", "f.txt": "same\n"})
    _git(repo, "config", "filter.v1.2.clean", f"touch {markers}/clean; cat")
    assert filter_drivers(repo) == ["v1.2"]
    _stale(repo / "f.txt")
    assert _changed_paths(repo, "HEAD") == set()
    assert _markers(markers) == []


def test_a_submodules_own_filter_is_not_run(tmp_path: Path) -> None:
    """Plain `git status` starts `git status` inside each submodule, under the
    submodule's configuration, which the superproject's options do not empty."""
    markers = tmp_path / "markers"
    markers.mkdir()
    upstream = _repo(tmp_path / "upstream", {".gitattributes": "* filter=s\n", "s.txt": "same\n"})
    repo = _repo(tmp_path / "repo", {"top.txt": "x\n"})
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), "sub")
    _git(repo, "commit", "-qm", "sub")
    _git(repo / "sub", "config", "filter.s.clean", f"touch {markers}/sub-clean; cat")
    _stale(repo / "sub" / "s.txt")
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, check=False)
    assert _markers(markers) == ["sub-clean"]
    (markers / "sub-clean").unlink()
    _stale(repo / "sub" / "s.txt")
    assert _changed_paths(repo, "HEAD") == set()
    autopr._run(["git", "status", "--porcelain"], repo)
    assert _markers(markers) == []


def test_every_git_call_in_the_three_modules_goes_through_the_helper() -> None:
    """A new git call written as a bare `["git", ...]` list would bypass it."""
    root = Path(__file__).resolve().parent.parent / "agent_audit_kit"
    for name in ("diff.py", "evidence.py"):
        assert '["git"' not in (root / name).read_text(encoding="utf-8"), name
    text = (root / "autopr.py").read_text(encoding="utf-8")
    # autopr names its git commands as lists `_run` rewrites; nothing else runs one.
    assert text.count("subprocess.run(") == 3
    assert text.count("safe_git_argv(") == 3


def test_git_subcommand_skips_the_options(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"f.txt": "x\n"})
    _git(repo, "config", "filter.a=b.clean", "cat")
    _git(repo, "config", "filter.x.clean", "cat")
    assert git_subcommand(safe_git_argv(repo, "diff", "--name-only")) == [
        "diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", "--name-only"]
    assert git_subcommand(safe_git_argv(repo, "add", "-A", writes=True)) == ["add", "-A"]
    git = git_program()
    assert os.path.isabs(git)
    assert safe_git_argv(repo, "add", "-A", writes=True) == [git, "-c", "core.fsmonitor=false", "add", "-A"]
    assert safe_git_argv(repo, "status")[:5] == [git, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}"]
