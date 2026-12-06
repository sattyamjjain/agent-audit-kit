"""`scripts/bot_pr.py` proposes a bot's files as a pull request and never pushes `main`.

Each case runs the script for real, in a clone of a bare repository under
`tmp_path`, with a fake `gh` first on PATH that logs its arguments and answers
as GitHub would: an open pull request or none, a created one, the refusal
GitHub returns while "Allow GitHub Actions to create and approve pull requests"
is off, or an unrelated failure. The refusal must leave the run green with a
warning naming the setting; anything else that fails must fail the run.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "bot_pr.py"
SETTING = "Allow GitHub Actions to create and approve pull requests"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the fake gh is a shebang script")

FAKE_GH = """\
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if args[:2] == ["pr", "list"]:
    print(os.environ.get("FAKE_GH_OPEN", ""))
elif args[:2] == ["pr", "create"]:
    mode = os.environ.get("FAKE_GH_CREATE", "ok")
    if mode == "refuse":
        sys.exit("pull request create failed: GraphQL: GitHub Actions is not "
                 "permitted to create or approve pull requests (createPullRequest)")
    if mode == "fail":
        sys.exit("HTTP 502: Bad Gateway (https://api.github.com/graphql)")
    print("https://github.com/o/r/pull/9")
elif args[:2] not in (["pr", "edit"], ["pr", "close"]):
    sys.exit(f"unexpected gh call: {args}")
"""


class Clone:
    """A working clone of a bare `origin`, with `main` pushed and a fake gh."""

    def __init__(self, root: Path) -> None:
        self.origin = root / "origin.git"
        self.work = root / "work"
        self.log = root / "gh.log"
        self.summary = root / "summary.md"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(f"#!{sys.executable}\n{FAKE_GH}", encoding="utf-8")
        gh.chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GH_", "FAKE_GH_"))}
        self.env.update(PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                        FAKE_GH_LOG=str(self.log), GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "--quiet", "--bare", str(self.origin), cwd=root)
        self.git("init", "--quiet", str(self.work), cwd=root)
        self.git("config", "user.name", "test-bot")
        self.git("config", "user.email", "test-bot@example.invalid")
        self.git("checkout", "--quiet", "-b", "main")
        (self.work / "data.json").write_text("{}\n", encoding="utf-8")
        (self.work / "other.txt").write_text("one\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "--quiet", "-m", "initial")
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "--quiet", "origin", "main")

    def git(self, *args: str, cwd: Path | None = None) -> str:
        out = subprocess.run(["git", *args], cwd=cwd or self.work, env=self.env,
                             capture_output=True, text=True, check=True)
        return out.stdout.strip()

    def origin_ref(self, ref: str) -> str:
        out = subprocess.run(["git", "rev-parse", "--verify", "--quiet", ref], cwd=self.origin,
                             env=self.env, capture_output=True, text=True)
        return out.stdout.strip()

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.work,
                              env={**self.env, **env}, capture_output=True, text=True, timeout=60)

    def gh_calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture()
def clone(tmp_path: Path) -> Clone:
    return Clone(tmp_path)


def _propose(clone: Clone, *extra: str, **env: str) -> subprocess.CompletedProcess[str]:
    return clone.run("--branch", "bot/x", "--title", "chore: refresh x", *extra, "data.json", **env)


def test_nothing_changed_proposes_nothing(clone: Clone) -> None:
    out = _propose(clone)
    assert out.returncode == 0, out.stderr
    assert "nothing to propose" in out.stdout
    assert clone.gh_calls() == []
    assert clone.origin_ref("refs/heads/bot/x") == ""


def test_nothing_changed_closes_the_open_pull_request(clone: Clone) -> None:
    out = _propose(clone, "--close-when-unchanged", FAKE_GH_OPEN="7")
    assert out.returncode == 0, out.stderr
    calls = clone.gh_calls()
    assert [c[:3] for c in calls] == [["pr", "list", "--head"], ["pr", "close", "7"]]
    assert "--comment" in calls[1]
    assert clone.origin_ref("refs/heads/bot/x") == ""


def test_nothing_changed_and_no_open_pull_request_closes_nothing(clone: Clone) -> None:
    out = _propose(clone, "--close-when-unchanged")
    assert out.returncode == 0, out.stderr
    assert [c[:2] for c in clone.gh_calls()] == [["pr", "list"]]


def test_a_change_goes_to_the_bot_branch_and_opens_a_pull_request(clone: Clone) -> None:
    main_before = clone.origin_ref("refs/heads/main")
    (clone.work / "data.json").write_text('{"n": 1}\n', encoding="utf-8")
    out = _propose(clone, GITHUB_STEP_SUMMARY=str(clone.summary))
    assert out.returncode == 0, out.stderr
    assert clone.origin_ref("refs/heads/main") == main_before, "main must not move"
    branch = clone.origin_ref("refs/heads/bot/x")
    assert clone.origin_ref(f"{branch}^") == main_before
    shown = subprocess.run(["git", "show", f"{branch}:data.json"], cwd=clone.origin,
                           env=clone.env, capture_output=True, text=True, check=True).stdout
    assert shown == '{"n": 1}\n'
    create = clone.gh_calls()[-1]
    assert create[:2] == ["pr", "create"]
    assert create[create.index("--base") + 1] == "main"
    assert create[create.index("--head") + 1] == "bot/x"
    assert create[create.index("--title") + 1] == "chore: refresh x"
    assert "approves them in the merge box" in create[create.index("--body") + 1]
    assert "pull/9" in clone.summary.read_text(encoding="utf-8")


def test_an_open_pull_request_is_updated_not_duplicated(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 2}\n', encoding="utf-8")
    out = _propose(clone, FAKE_GH_OPEN="7")
    assert out.returncode == 0, out.stderr
    calls = clone.gh_calls()
    assert [c[:3] for c in calls] == [["pr", "list", "--head"], ["pr", "edit", "7"]]
    assert clone.origin_ref("refs/heads/bot/x")


def test_the_setting_refusal_warns_names_the_setting_and_stays_green(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 3}\n', encoding="utf-8")
    out = _propose(clone, FAKE_GH_CREATE="refuse", GITHUB_REPOSITORY="o/r",
                   GITHUB_STEP_SUMMARY=str(clone.summary))
    assert out.returncode == 0, out.stderr
    assert out.stdout.count("::warning") == 1
    assert SETTING in out.stdout
    summary = clone.summary.read_text(encoding="utf-8")
    assert SETTING in summary
    assert "https://github.com/o/r/compare/main...bot/x?expand=1" in summary
    assert clone.origin_ref("refs/heads/bot/x"), "the branch is pushed even when the PR is refused"
    assert all(c[-2:] == ["--repo", "o/r"] for c in clone.gh_calls())


def test_any_other_gh_failure_fails_the_run(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 4}\n', encoding="utf-8")
    out = _propose(clone, FAKE_GH_CREATE="fail")
    assert out.returncode == 1
    assert "502" in out.stderr
    assert "::error::" in out.stderr


@pytest.mark.parametrize("args", [
    ("--branch", "main", "--title", "t", "data.json"),
    ("--branch", "release", "--base", "release", "--title", "t", "data.json"),
    ("--branch", "bot/x", "--title", "t"),
    ("--branch", "bot/x", "--title", "t", "--tracked", "data.json"),
])
def test_bad_arguments_change_nothing(clone: Clone, args: tuple[str, ...]) -> None:
    (clone.work / "data.json").write_text('{"n": 5}\n', encoding="utf-8")
    main_before = clone.origin_ref("refs/heads/main")
    out = clone.run(*args)
    assert out.returncode == 2
    assert clone.origin_ref("refs/heads/main") == main_before
    assert clone.gh_calls() == []
    assert clone.git("diff", "--cached", "--name-only") == ""


def test_tracked_stages_every_tracked_change_and_nothing_untracked(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 6}\n', encoding="utf-8")
    (clone.work / "other.txt").write_text("two\n", encoding="utf-8")
    (clone.work / "scratch.sarif").write_text("{}\n", encoding="utf-8")
    out = clone.run("--branch", "bot/x", "--title", "t", "--tracked")
    assert out.returncode == 0, out.stderr
    files = clone.git("show", "--name-only", "--format=", "HEAD").splitlines()
    assert sorted(files) == ["data.json", "other.txt"]


def test_named_paths_stage_only_those_paths(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 7}\n', encoding="utf-8")
    (clone.work / "other.txt").write_text("three\n", encoding="utf-8")
    out = _propose(clone)
    assert out.returncode == 0, out.stderr
    assert clone.git("show", "--name-only", "--format=", "HEAD").splitlines() == ["data.json"]


def test_a_rerun_rebuilds_the_branch_on_the_newer_main(clone: Clone) -> None:
    (clone.work / "data.json").write_text('{"n": 8}\n', encoding="utf-8")
    assert _propose(clone).returncode == 0
    clone.git("checkout", "--quiet", "main")
    clone.git("reset", "--quiet", "--hard", "origin/main")
    (clone.work / "other.txt").write_text("moved\n", encoding="utf-8")
    clone.git("commit", "--quiet", "-am", "main moves on")
    clone.git("push", "--quiet", "origin", "main")
    (clone.work / "data.json").write_text('{"n": 9}\n', encoding="utf-8")
    out = _propose(clone, FAKE_GH_OPEN="7")
    assert out.returncode == 0, out.stderr
    assert clone.origin_ref("refs/heads/bot/x^") == clone.origin_ref("refs/heads/main")


def test_body_file_leads_and_the_run_link_follows(clone: Clone, tmp_path: Path) -> None:
    body = tmp_path / "body.md"
    body.write_text("kept these packages:\n\n- left-pad\n", encoding="utf-8")
    (clone.work / "data.json").write_text('{"n": 10}\n', encoding="utf-8")
    out = _propose(clone, "--body-file", str(body), GITHUB_REPOSITORY="o/r",
                   GITHUB_RUN_ID="42", GITHUB_WORKFLOW="Bundled malicious-release feed")
    assert out.returncode == 0, out.stderr
    create = clone.gh_calls()[-1]
    text = create[create.index("--body") + 1]
    assert text.startswith("kept these packages:")
    assert "Opened by Bundled malicious-release feed, run https://github.com/o/r/actions/runs/42." in text
    assert text.index("left-pad") < text.index("actions/runs/42") < text.index("merge box")
