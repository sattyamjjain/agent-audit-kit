"""A newer push to a pull request cancels the runs it makes outdated.

Every workflow that runs on `pull_request` shares the account's runners with
every other repository the owner runs CI for. A run on a commit the pull
request no longer points at tests nothing anyone will merge. On 20 Dec 2026,
41 such runs in six workflows (CodeQL, the self-scan, registry parity, the
Pyodide playground, the PR fuzz job and the link check) kept going for about
876 minutes after a newer push had started their replacements, most of them
after a rebase in a merge queue.

So each one keys a concurrency group on the pull request number and cancels
in progress only for `pull_request` events. A push to `main`, a schedule or a
manual run is keyed on its commit and is never cancelled: two merges in a row
each keep the run that tests their own commit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
CANCEL_ONLY_PULL_REQUESTS = "${{ github.event_name == 'pull_request' }}"


def _load(path: Path) -> dict[Any, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _triggers(data: dict[Any, Any]) -> Any:
    # PyYAML reads a bare `on:` key as the boolean True.
    return data.get(True, data.get("on"))


def _pull_request_workflows() -> list[str]:
    names = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        triggers = _triggers(_load(path))
        events = [triggers] if isinstance(triggers, str) else list(triggers or [])
        if "pull_request" in events:
            names.append(path.name)
    return names


PULL_REQUEST_WORKFLOWS = _pull_request_workflows()


def test_the_pull_request_workflows_are_found() -> None:
    assert "ci.yml" in PULL_REQUEST_WORKFLOWS
    assert "codeql.yml" in PULL_REQUEST_WORKFLOWS
    assert len(PULL_REQUEST_WORKFLOWS) >= 10


@pytest.mark.parametrize("name", PULL_REQUEST_WORKFLOWS)
def test_a_newer_push_cancels_the_outdated_run(name: str) -> None:
    concurrency = _load(WORKFLOWS / name).get("concurrency")
    assert isinstance(concurrency, dict), f"{name} has no top-level concurrency group"
    group = concurrency.get("group", "")
    assert "github.event.pull_request.number" in group, group
    # Outside a pull request the group falls back to the commit, so a push to
    # main never shares a group with the next push and is never cancelled.
    assert "|| github.sha" in group, group
    assert concurrency.get("cancel-in-progress") == CANCEL_ONLY_PULL_REQUESTS, name


def test_no_two_workflows_share_a_group() -> None:
    groups = [_load(WORKFLOWS / name)["concurrency"]["group"] for name in PULL_REQUEST_WORKFLOWS]
    # `${{ github.workflow }}` is the workflow's name; ci.yml writes a literal prefix.
    literal = [g for g in groups if "github.workflow" not in g]
    assert len(literal) == len(set(literal)), literal
    names = [_load(WORKFLOWS / name).get("name") for name in PULL_REQUEST_WORKFLOWS]
    assert len(names) == len(set(names)), names
