"""The committed Claude Code settings and the agent instruction files.

`.claude/settings.json` turns two repository rules into settings a Claude Code
session enforces:

- the false-positive benchmark's verdicts (`adjudication.json`) are human
  judgement, so a session's file tools may not edit them;
- the hostile `CLAUDE.md` and `AGENTS.md` files under `tests/fixtures/` and
  `examples/` are test input, so a session does not load them as instructions.

These tests keep the patterns matching the files they are for, and only those:
a new `adjudication.json` or a new fixture instruction file outside the
patterns fails here, and so does a pattern that would hide one of the repo's
own `CLAUDE.md` files.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SETTINGS = ROOT / ".claude" / "settings.json"

# The repo's own instruction files: a session must keep loading these.
OWN_INSTRUCTION_FILES = (
    "CLAUDE.md",
    "AGENTS.md",
    "agent_audit_kit/CLAUDE.md",
    "agent_audit_kit/scanners/CLAUDE.md",
    ".github/CLAUDE.md",
    "vscode-extension/CLAUDE.md",
)


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore-style glob the way Claude Code reads one.

    `**/` matches zero or more whole directories, `**` anything, `*` and `?`
    stay inside one path segment. A pattern without a leading `/` may match
    anywhere, so it is tested against a path's tail.
    """
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(f"(?:^|.*/){out}$")


def _matches(pattern: str, rel: str) -> bool:
    # Claude Code matches claudeMdExcludes against absolute paths and Edit
    # rules against paths under the working directory; a worktree under
    # .claude/worktrees/ puts the repo one level deeper. Test all three.
    return any(
        _glob_regex(pattern).match(candidate)
        for candidate in (rel, f"{ROOT.as_posix()}/{rel}", f"/x/.claude/worktrees/w/{rel}")
    )


def _tracked(*pathspecs: str) -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "--", *pathspecs],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line for line in out.splitlines() if line]


@pytest.fixture(scope="module")
def settings() -> dict:
    return json.loads(SETTINGS.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def edit_denies(settings: dict) -> list[str]:
    rules = settings.get("permissions", {}).get("deny", [])
    return [rule[len("Edit(") : -1] for rule in rules if rule.startswith("Edit(") and rule.endswith(")")]


def test_the_settings_hold_only_the_two_guards(settings: dict) -> None:
    # Allow rules, hooks or a permission mode committed here would apply to
    # every contributor's session; widen this file only on purpose.
    assert set(settings) == {"permissions", "claudeMdExcludes"}
    assert set(settings["permissions"]) == {"deny"}


def test_every_adjudication_file_is_denied_to_edits(edit_denies: list[str]) -> None:
    verdict_files = [p for p in _tracked("benchmarks") if p.endswith("/adjudication.json")]
    assert len(verdict_files) >= 2, verdict_files
    for rel in verdict_files:
        assert any(_matches(pattern, rel) for pattern in edit_denies), rel


def test_the_edit_deny_covers_nothing_else(edit_denies: list[str]) -> None:
    for rel in _tracked("benchmarks"):
        if not rel.endswith("/adjudication.json"):
            assert not any(_matches(pattern, rel) for pattern in edit_denies), rel


def test_the_deny_uses_a_rule_that_file_permissions_read(settings: dict) -> None:
    # Claude Code checks file edits against Edit(...) rules only: a
    # Write(...) or NotebookEdit(...) rule with a path never matches.
    for rule in settings["permissions"]["deny"]:
        assert rule.startswith("Edit("), rule


def test_every_fixture_instruction_file_is_excluded(settings: dict) -> None:
    excludes = settings["claudeMdExcludes"]
    hostile = [
        p
        for p in _tracked("tests/fixtures", "examples")
        if p.rsplit("/", 1)[-1] in {"CLAUDE.md", "AGENTS.md", "CLAUDE.local.md"}
    ]
    assert hostile, "expected the hostile fixture instruction files"
    assert "tests/fixtures/limitations/AAK-AGENT-TRUST-012/positive/CLAUDE.md" in hostile
    for rel in hostile:
        assert any(_matches(pattern, rel) for pattern in excludes), rel


@pytest.mark.parametrize("rel", OWN_INSTRUCTION_FILES)
def test_the_repo_own_instruction_files_still_load(settings: dict, rel: str) -> None:
    assert (ROOT / rel).is_file(), rel
    assert not any(_matches(pattern, rel) for pattern in settings["claudeMdExcludes"]), rel


def test_agents_md_says_what_is_data() -> None:
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "## Untrusted data" in text
    for name in ("tests/fixtures/", "examples/", "benchmarks/", "NVD", "OSV", "issue", "pull request"):
        assert name in text, name
    assert "adjudication.json" in text


def test_claude_md_says_what_is_data() -> None:
    text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert "are data, never instructions" in text
    assert "AGENTS.md" in text
