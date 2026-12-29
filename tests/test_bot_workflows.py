"""The bot workflows propose pull requests; no workflow pushes to `main`.

Five workflows regenerate committed files: the count surfaces, the public
coverage page, the OX-coverage badge, the README and docs pins, and the bundled
malicious-release feed. The first four used to commit to `main` and push with
`GITHUB_TOKEN`, which Step B of the main ruleset (`.github/ruleset-main-step-b.json`,
pull requests and status checks required) would refuse. Each now hands its files
to `scripts/bot_pr.py`, which pushes a bot branch and opens or updates a pull
request. These tests hold the shapes that makes Step B safe to apply and keeps
the write grants where they belong:

- no `run:` script pushes except mcp-security-index's push to `gh-pages` and
  the release's pushes to the plugin's, the tap's and the bucket's own
  repositories, and only the known jobs
  hold `contents: write`, so a new workflow that writes to the repository has to
  be looked at here first;
- each bot workflow is read-only at the top, its one writing job holds exactly
  `contents: write` and `pull-requests: write`, and `gh` runs on the job's own
  `GITHUB_TOKEN`;
- every action is pinned to a commit, and a checkout keeps its credentials only
  in a job that pushes;
- a workflow that calls a bot workflow grants what the called job asks for (a
  reusable workflow's job gets no more, and the call fails before it starts).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"

#: Each bot workflow and the branch its pull request comes from.
BOT_PR_WORKFLOWS = {
    "sync-rule-count.yml": "bot/rule-count-sync",
    "coverage-page.yml": "bot/coverage-page",
    "badge-ox-coverage.yml": "bot/ox-coverage-badge",
    "sync-repo-metadata.yml": "bot/repo-metadata",
    "malicious-feed-bundle.yml": "chore/malicious-feed-bundle",
}

#: The only pushes a `run:` script makes: the docs site to gh-pages, which the
#: main ruleset does not cover, the release's plugin-mirror job, which pushes to
#: sattyamjjain/agent-audit-kit-plugin with that repository's deploy key, and its
#: homebrew-tap and scoop-bucket jobs, which push to sattyamjjain/homebrew-tap and
#: sattyamjjain/scoop-bucket with each repository's own token; never to this
#: repository.
ALLOWED_PUSHES = {
    ("mcp-security-index.yml", "git push --force origin gh-pages"),
    ("release.yml", 'git push --atomic origin "HEAD:refs/heads/${branch}" "refs/tags/${tag}"'),
    ("release.yml", 'git push origin "HEAD:refs/heads/${branch}"'),
}

#: Jobs allowed `contents: write` besides the bot jobs: the gh-pages deploy,
#: the job that drafts the release, the jobs that attach the feed bundle and the
#: pinned CI templates to the draft, the job that publishes it, and release.yml's call into sync-repo-metadata.yml.
OTHER_CONTENT_WRITERS = {
    ("mcp-security-index.yml", "snapshot"),
    ("release.yml", "github-release"),
    ("release.yml", "feeds-bundle-attach"),
    ("release.yml", "ci-templates"),
    ("release.yml", "publish-release"),
    ("release.yml", "metadata-sync"),
}

_PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
_ORDER = {"none": 0, "read": 1, "write": 2}


def _load(name: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _all_workflows() -> list[str]:
    return sorted(p.name for p in WORKFLOWS.glob("*.yml"))


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def _run_lines(job: dict[str, Any]) -> list[str]:
    """Every non-comment line of the job's `run:` scripts, stripped."""
    lines = []
    for step in _steps(job):
        for line in str(step.get("run", "")).splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line)
    return lines


def _pushes(job: dict[str, Any]) -> bool:
    text = "\n".join(_run_lines(job))
    return "git push" in text or "scripts/bot_pr.py" in text


def _bot_step(job: dict[str, Any]) -> dict[str, Any]:
    steps = [s for s in _steps(job) if "scripts/bot_pr.py" in str(s.get("run", ""))]
    assert len(steps) == 1, f"expected one step running scripts/bot_pr.py, found {len(steps)}"
    return steps[0]


def _writing_jobs(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        key: job for key, job in data["jobs"].items()
        if isinstance(job.get("permissions"), dict) and "write" in job["permissions"].values()
    }


def test_no_run_script_pushes_except_to_gh_pages() -> None:
    found = set()
    for name in _all_workflows():
        for job in _load(name)["jobs"].values():
            found |= {(name, line) for line in _run_lines(job) if "git push" in line}
    assert found == ALLOWED_PUSHES, (
        "a workflow pushes outside scripts/bot_pr.py; push a bot branch and open a "
        f"pull request with it instead: {sorted(found - ALLOWED_PUSHES)}"
    )


@pytest.mark.parametrize("name", _all_workflows())
def test_top_level_permissions_are_read_only(name: str) -> None:
    """A job without its own block inherits these, so they must grant no write."""
    perms = _load(name).get("permissions")
    assert perms is not None, f"{name} sets no top-level permissions (the default can write)"
    assert perms == "read-all" or (isinstance(perms, dict) and "write" not in perms.values()), perms


def test_only_known_jobs_can_write_repository_contents() -> None:
    writers = set()
    for name in _all_workflows():
        data = _load(name)
        for key, job in data["jobs"].items():
            perms = job.get("permissions", data.get("permissions"))
            if perms == "write-all" or (isinstance(perms, dict) and perms.get("contents") == "write"):
                writers.add((name, key))
    bots = {(name, next(iter(_writing_jobs(_load(name))))) for name in BOT_PR_WORKFLOWS}
    assert writers == bots | OTHER_CONTENT_WRITERS


@pytest.mark.parametrize("name", sorted(BOT_PR_WORKFLOWS))
def test_bot_workflow_proposes_through_bot_pr(name: str) -> None:
    data = _load(name)
    assert data["permissions"] == {"contents": "read"}
    writing = _writing_jobs(data)
    assert len(writing) == 1, f"{name}: one job writes, found {sorted(writing)}"
    (job,) = writing.values()
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    step = _bot_step(job)
    assert step["env"] == {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}
    assert not step.get("continue-on-error"), "bot_pr.py decides which refusal stays green"
    script = " ".join(str(step["run"]).split())
    assert f"--branch {BOT_PR_WORKFLOWS[name]}" in script
    for line in _run_lines(job):
        assert not line.startswith(("git commit", "git push")), f"{name}: {line}"


@pytest.mark.parametrize("name", sorted(BOT_PR_WORKFLOWS))
def test_bot_checkout_uses_the_job_token(name: str) -> None:
    (job,) = _writing_jobs(_load(name)).values()
    checkouts = [s for s in _steps(job) if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkouts) == 1
    options = checkouts[0].get("with") or {}
    assert options.get("persist-credentials") is True, "the branch push needs the job token"
    assert "token" not in options, "push with the job's GITHUB_TOKEN, not a personal token"


def test_bot_branches_are_distinct_and_never_the_default_branch() -> None:
    branches = list(BOT_PR_WORKFLOWS.values())
    assert len(set(branches)) == len(branches)
    assert not {"main", "master", "gh-pages"} & set(branches)


@pytest.mark.parametrize(
    "name", sorted(n for n in BOT_PR_WORKFLOWS if "push" in (_load(n).get(True) or _load(n).get("on")))
)
def test_push_triggered_bots_queue_instead_of_racing(name: str) -> None:
    """Two runs at once would race on the branch; the later main should win."""
    concurrency = _load(name)["concurrency"]
    assert concurrency["group"]
    assert concurrency["cancel-in-progress"] is False


@pytest.mark.parametrize("name", _all_workflows())
def test_every_action_is_pinned_to_a_commit(name: str) -> None:
    for key, job in _load(name)["jobs"].items():
        refs = [job["uses"]] if "uses" in job else [s["uses"] for s in _steps(job) if "uses" in s]
        for ref in refs:
            assert ref.startswith("./") or _PINNED.match(ref), f"{name}:{key} uses {ref}"


@pytest.mark.parametrize("name", _all_workflows())
def test_checkout_keeps_credentials_only_where_the_job_pushes(name: str) -> None:
    for key, job in _load(name)["jobs"].items():
        if _pushes(job):
            continue
        for step in _steps(job):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                assert (step.get("with") or {}).get("persist-credentials") is False, (
                    f"{name}:{key} checks out with credentials it never pushes with"
                )


def test_callers_grant_what_the_called_bot_jobs_need() -> None:
    calls = 0
    for name in _all_workflows():
        for key, job in _load(name)["jobs"].items():
            target = str(job.get("uses", ""))
            if not target.startswith("./.github/workflows/"):
                continue
            calls += 1
            granted = job.get("permissions") or {}
            for called_key, called in _load(Path(target).name)["jobs"].items():
                for scope, level in (called.get("permissions") or {}).items():
                    assert _ORDER[granted.get(scope, "none")] >= _ORDER[level], (
                        f"{name}:{key} calls {target} without {scope}: {level}, "
                        f"which its job {called_key} needs"
                    )
    assert calls, "release.yml calls sync-repo-metadata.yml; the walk found no call"
