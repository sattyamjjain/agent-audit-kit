#!/usr/bin/env python3
"""Propose a bot workflow's regenerated files as a pull request, never a push to main.

The workflows that regenerate committed files (the count surfaces, the public
coverage page, the OX-coverage badge, the README and docs pins, the bundled
malicious-release feed) used to commit to ``main`` and push. A ruleset that
requires pull requests and status checks on ``main`` refuses such a push, so
each of them hands its changes to this script, which:

1. stages the named paths (with ``--tracked``, every tracked change) and stops
   when nothing is staged. With ``--close-when-unchanged`` it then also closes
   the bot's open pull request: a deterministic generator that changes nothing
   on the current ``main`` means ``main`` already carries what that pull
   request proposed, and merging an older copy could only move it back;
2. commits on ``--branch``, rebuilt from the checked-out commit on every run,
   and force-pushes that branch. A branch named like ``--base`` or ``main`` is
   refused, so this script cannot push to the default branch;
3. edits the open pull request for the branch, or opens one with ``gh``.

GitHub refuses step 3 for ``GITHUB_TOKEN`` until the repository owner ticks
"Allow GitHub Actions to create and approve pull requests" (Settings > Actions
> General > Workflow permissions). That refusal prints a warning naming the
setting and writes the link that opens the pull request by hand to the job
summary, and the run stays green: a setting nobody has turned on yet must not
turn a nightly job red. Any other git or ``gh`` failure fails the run.

GitHub holds the CI runs of a pull request that ``GITHUB_TOKEN`` opens or
updates until someone with write access approves them in the merge box, so the
body ends with that note.

Exit codes: 0 proposed, nothing to propose, or refused by the setting; 1 a git
or ``gh`` command failed; 2 bad arguments.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

SETTING = "Allow GitHub Actions to create and approve pull requests"
SETTING_PATH = "Settings > Actions > General > Workflow permissions"
# GitHub's wording, as `gh pr create` relays it: "GitHub Actions is not
# permitted to create or approve pull requests (createPullRequest)".
_REFUSAL = "not permitted to create or approve pull requests"
CI_NOTE = (
    "GitHub holds the CI runs of a pull request that GITHUB_TOKEN opens or "
    "updates until someone with write access approves them in the merge box. "
    "Approve them and wait for the checks before merging."
)


class StepFailed(Exception):
    """A git or gh command failed; the message says which and why."""


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise StepFailed(f"{cmd[0]} is not installed: {exc}") from exc
    if check and proc.returncode != 0:
        said = (proc.stderr or proc.stdout).strip()
        raise StepFailed(f"`{' '.join(cmd[:3])}` exited {proc.returncode}: {said}")
    return proc


def _gh(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    repo = os.environ.get("GITHUB_REPOSITORY")
    return _run(["gh", *args, *(["--repo", repo] if repo else [])], check=check)


def _summary(lines: list[str]) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


def _repo_url() -> str:
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    return f"{server}/{repo}" if repo else ""


def compare_url(branch: str, base: str) -> str:
    """Where a person opens the pull request by hand; empty outside Actions."""
    repo = _repo_url()
    return f"{repo}/compare/{base}...{branch}?expand=1" if repo else ""


def pr_body(text: str) -> str:
    """The caller's text, then where the pull request came from, then the CI note."""
    parts = [text.strip()] if text.strip() else []
    run_id = os.environ.get("GITHUB_RUN_ID")
    workflow = os.environ.get("GITHUB_WORKFLOW", "a bot workflow")
    if run_id and _repo_url():
        parts.append(f"Opened by {workflow}, run {_repo_url()}/actions/runs/{run_id}.")
    parts.append(CI_NOTE)
    return "\n\n".join(parts) + "\n"


def stage(paths: list[str], tracked: bool) -> bool:
    """Stage the bot's files; True when anything is staged."""
    _run(["git", "add", "-u"] if tracked else ["git", "add", "--", *paths])
    rc = _run(["git", "diff", "--cached", "--quiet"], check=False).returncode
    if rc not in (0, 1):
        raise StepFailed(f"`git diff --cached --quiet` exited {rc}")
    if rc == 1:
        print(_run(["git", "diff", "--cached", "--stat"]).stdout.rstrip())
    return rc == 1


def open_pr(branch: str, base: str) -> str:
    """The number of the open pull request from ``branch`` into ``base``, or ''."""
    return _gh([
        "pr", "list", "--head", branch, "--base", base, "--state", "open",
        "--json", "number", "--jq", ".[0].number // empty",
    ]).stdout.strip()


def close_stale(branch: str, base: str) -> None:
    number = open_pr(branch, base)
    if not number:
        print(f"nothing to propose; no open pull request from {branch}")
        return
    sha = _run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip()
    _gh(["pr", "close", number, "--comment",
         f"Closed by the bot that opened it: regenerating on {base} at {sha} "
         f"changed nothing, so {base} already carries what this proposed."])
    print(f"nothing to propose; closed pull request #{number}, which {base} no longer needs")


def push_branch(branch: str, message: str) -> None:
    _run(["git", "switch", "--force-create", branch])
    _run(["git", "commit", "--quiet", "-m", message])
    _run(["git", "push", "--force", "origin", f"HEAD:refs/heads/{branch}"])
    print(f"pushed {branch} ({_run(['git', 'rev-parse', '--short', 'HEAD']).stdout.strip()})")


def refused(branch: str, base: str) -> None:
    link = compare_url(branch, base)
    where = f" Open it by hand: {link}" if link else ""
    print(
        "::warning title=Pull request not opened::GitHub does not let GITHUB_TOKEN "
        f"open pull requests here. Branch {branch} is pushed.{where} To let the "
        f"bots open them, tick \"{SETTING}\" under {SETTING_PATH}."
    )
    _summary([
        "### Pull request not opened", "",
        f"Branch `{branch}` is pushed, but GitHub refused to let `GITHUB_TOKEN` "
        f"open its pull request: \"{SETTING}\" is off under {SETTING_PATH}.",
        *(["", f"Open it by hand: {link}"] if link else []),
    ])


def propose(branch: str, base: str, title: str, body: str) -> None:
    number = open_pr(branch, base)
    if number:
        _gh(["pr", "edit", number, "--title", title, "--body", body])
        print(f"updated pull request #{number}")
        _summary([f"Updated pull request #{number} from `{branch}`."])
        return
    proc = _gh(["pr", "create", "--base", base, "--head", branch,
                "--title", title, "--body", body], check=False)
    if proc.returncode == 0:
        print(f"opened {proc.stdout.strip()}")
        _summary([f"Opened {proc.stdout.strip()} from `{branch}`."])
        return
    if _REFUSAL in (proc.stderr + proc.stdout).lower():
        refused(branch, base)
        return
    raise StepFailed(f"`gh pr create` exited {proc.returncode}: {proc.stderr.strip()}")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--branch", required=True, help="the bot's branch, rebuilt each run")
    p.add_argument("--base", default="main", help="the branch the pull request targets")
    p.add_argument("--title", required=True, help="pull request title")
    p.add_argument("--message", help="commit message (default: the title)")
    p.add_argument("--body-file", help="text that opens the pull request body")
    p.add_argument("--tracked", action="store_true", help="stage every tracked change (git add -u)")
    p.add_argument("--close-when-unchanged", action="store_true",
                   help="close the open pull request when nothing changed")
    p.add_argument("paths", nargs="*", help="paths to stage when --tracked is not given")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.branch in (args.base, "main"):
        parser.error(f"--branch {args.branch!r} is the base branch; a bot proposes, it never pushes there")
    if bool(args.paths) == args.tracked:
        parser.error("give the paths to stage, or --tracked, not both")
    text = ""
    if args.body_file:
        with open(args.body_file, encoding="utf-8") as fh:
            text = fh.read()
    try:
        if not stage(args.paths, args.tracked):
            if args.close_when_unchanged:
                close_stale(args.branch, args.base)
            else:
                print("nothing to propose")
            return 0
        push_branch(args.branch, args.message or args.title)
        propose(args.branch, args.base, args.title, pr_body(text))
    except StepFailed as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
