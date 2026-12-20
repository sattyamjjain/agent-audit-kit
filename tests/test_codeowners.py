""".github/CODEOWNERS parses, and the paths a release depends on have an owner.

GitHub reads CODEOWNERS silently: a line it cannot parse is skipped, and a
pattern for a path that moved matches nothing, so a broken file shows up only
as a review nobody was asked for. GitHub matches the last pattern that fits a
file, so the catch-all has to come first or it overrides every narrower line.

The file keeps to three pattern forms, `*`, `/file` and `/dir/`, which this test
matches exactly rather than reimplementing gitignore syntax.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CODEOWNERS = REPO / ".github" / "CODEOWNERS"

#: A GitHub user (`@name`), a team (`@org/team`) or an email address.
_OWNER = re.compile(
    r"^(?:@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[A-Za-z0-9_.-]+)?"
    r"|[^@\s]+@[^@\s]+\.[^@\s]+)$"
)
_FILE = re.compile(r"^/[A-Za-z0-9_.][A-Za-z0-9_./-]*[A-Za-z0-9_]$")
_DIR = re.compile(r"^/[A-Za-z0-9_.][A-Za-z0-9_./-]*/$")

#: What a release builds, signs, publishes or gates on, and the repository's
#: own controls. Each needs a line of its own, so a second maintainer added to
#: `*` does not become its owner by default.
RELEASE_CRITICAL = (
    "pyproject.toml",
    "agent_audit_kit/__init__.py",
    "agent_audit_kit/rules/builtin.py",
    "agent_audit_kit/data/vuln_db.json",
    "rules.json",
    ".github/workflows/release.yml",
    ".github/workflows/build-and-attest.yml",
    ".github/workflows/ci.yml",
    "action.yml",
    "entrypoint.sh",
    "Dockerfile",
    ".dockerignore",
    ".pre-commit-hooks.yaml",
    "ci/gitlab/agent-audit-kit.gitlab-ci.yml",
    # What the standalone binaries are built from and bundle (the spec, the
    # pinned lock) and the table that names their targets.
    "packaging/assets.py",
    "packaging/pyinstaller/aak.spec",
    "packaging/pyinstaller/requirements.txt",
    # What the Homebrew tap, Scoop bucket and winget jobs render and publish.
    "packaging/homebrew/agent-audit-kit.rb.tmpl",
    "scripts/render_packaging.py",
    "scripts/release_sbom.py",
    "scripts/sync_repo_metadata.py",
    "scripts/check_cve_deferrals.py",
    ".github/CODEOWNERS",
    ".github/ruleset-main.json",
    "SECURITY.md",
    ".agent-audit-kit.yml",
)

#: What decides whether a change passes, what an AI session is told, and human
#: judgement no script may rewrite. A pull request that weakens a test or edits a
#: session's instructions is judged by its own copy, so these get a line of their
#: own too.
VERIFIERS_AND_JUDGEMENT = (
    "tests/conftest.py",
    "tests/test_codeowners.py",
    ".claude/rules/areas/scanners.md",
    ".claude/auto-memory/config.json",
    "benchmarks/false_positive/adjudication.json",
    "benchmarks/false_positive/instruction_files/adjudication.json",
    ".github/ruleset-main-step-b.json",
)

#: Listed before the file exists, with the reason.
NOT_YET_PRESENT = {
    "/.aak-baseline.json": "the scan baseline, which arrives with baselines and waivers",
}


def _rules() -> list[tuple[int, str, list[str]]]:
    rules = []
    for number, raw in enumerate(CODEOWNERS.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pattern, *owners = line.split()
        rules.append((number, pattern, owners))
    return rules


def _matches(pattern: str, rel: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("/"):
        return rel.startswith(pattern[1:])
    return rel == pattern[1:]


def _last_match(rel: str) -> tuple[str, list[str]] | None:
    found = None
    for _, pattern, owners in _rules():
        if _matches(pattern, rel):
            found = (pattern, owners)
    return found


def test_codeowners_exists_where_github_reads_it() -> None:
    assert CODEOWNERS.is_file()
    # GitHub uses the first of .github/, the root and docs/; a second copy
    # elsewhere would be ignored and mislead whoever edits it.
    assert not (REPO / "CODEOWNERS").exists()
    assert not (REPO / "docs" / "CODEOWNERS").exists()


def test_every_line_has_a_supported_pattern_and_valid_owners() -> None:
    rules = _rules()
    assert rules, "CODEOWNERS has no rules"
    for number, pattern, owners in rules:
        assert pattern == "*" or _FILE.match(pattern) or _DIR.match(pattern), (
            f"line {number}: {pattern!r} is not `*`, `/file` or `/dir/`"
        )
        assert owners, f"line {number}: {pattern!r} names no owner"
        for owner in owners:
            assert _OWNER.match(owner), f"line {number}: {owner!r} is not a user, team or email"


def test_catch_all_comes_first() -> None:
    first_pattern = _rules()[0][1]
    assert first_pattern == "*", (
        "the catch-all must be the first rule: GitHub uses the last match, so a "
        "later `*` would override every narrower line"
    )
    assert [p for _, p, _ in _rules()].count("*") == 1


def test_no_pattern_is_listed_twice() -> None:
    patterns = [p for _, p, _ in _rules()]
    assert len(patterns) == len(set(patterns))


@pytest.mark.parametrize("rel", RELEASE_CRITICAL)
def test_release_critical_path_has_its_own_owner_line(rel: str) -> None:
    assert (REPO / rel).is_file(), f"{rel} moved; update RELEASE_CRITICAL and CODEOWNERS"
    match = _last_match(rel)
    assert match is not None
    pattern, owners = match
    assert pattern != "*", f"{rel} is owned only through the catch-all"
    assert owners


@pytest.mark.parametrize("rel", VERIFIERS_AND_JUDGEMENT)
def test_verifiers_and_human_judgement_have_their_own_owner_line(rel: str) -> None:
    assert (REPO / rel).is_file(), f"{rel} moved; update VERIFIERS_AND_JUDGEMENT and CODEOWNERS"
    match = _last_match(rel)
    assert match is not None and match[0] != "*", f"{rel} is owned only through the catch-all"


def test_every_narrow_pattern_names_something_that_exists() -> None:
    """A pattern for a path that moved matches nothing and asks nobody."""
    for number, pattern, _ in _rules():
        if pattern == "*" or pattern in NOT_YET_PRESENT:
            continue
        target = REPO / pattern.strip("/")
        if pattern.endswith("/"):
            assert target.is_dir(), f"line {number}: {pattern} is not a directory here"
        else:
            assert target.is_file(), f"line {number}: {pattern} is not a file here"


def test_not_yet_present_entries_are_still_listed_and_still_absent() -> None:
    patterns = {p for _, p, _ in _rules()}
    for pattern in NOT_YET_PRESENT:
        assert pattern in patterns, f"{pattern} left CODEOWNERS; drop it from NOT_YET_PRESENT"
        assert not (REPO / pattern.strip("/")).exists(), (
            f"{pattern} exists now; drop it from NOT_YET_PRESENT"
        )
