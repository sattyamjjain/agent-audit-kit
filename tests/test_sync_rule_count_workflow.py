"""The rule-count bot commits everything its sync scripts rewrote.

`sync-rule-count.yml` runs `sync_rule_count.py --regenerate` and
`sync_scanner_count.py`, then commits what they rewrote. Its commit step
used to `git add` four named files while the scripts also rewrite
`scanners.json`, `docs/rules.md` and the anchored docs pages, so a run that
touched any of those would have pushed a partial sync and left the rest
drifting on main. A hand-copied file list is the failure this repo keeps
having; staging every tracked change commits exactly what the sync rewrote.

The bot now proposes the sync as a pull request through `scripts/bot_pr.py`
(`tests/test_bot_workflows.py` holds that shape); `--tracked` is that script's
`git add -u`, which `tests/test_bot_pr.py` runs for real.
"""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "sync-rule-count.yml"


def _step_runs() -> dict[str, str]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return {step.get("name", ""): step.get("run", "") for step in data["jobs"]["sync"]["steps"]}


def test_the_sync_steps_are_the_ones_this_guard_assumes() -> None:
    runs = _step_runs()
    assert "python scripts/sync_rule_count.py --regenerate" in runs["Regenerate bundle + sync surfaces"]
    assert "python scripts/sync_scanner_count.py" in runs["Sync scanner-module count"]


def test_the_pull_request_carries_every_tracked_file_the_sync_rewrote() -> None:
    runs = _step_runs()
    script = " ".join(runs["Open or update the pull request"].split())
    assert "python scripts/bot_pr.py --tracked" in script, (
        "stage with --tracked (git add -u) so the pull request carries every file "
        f"the sync scripts rewrote, not a hand-kept list; got {script}"
    )
