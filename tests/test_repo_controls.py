"""The repository-control files say what the owner steps rely on.

`.github/ruleset-main.json` is applied by hand (`launch/repo-controls.md`), so
nothing in CI would notice a rule added to it that breaks the four workflows
that push to `main`. The issue chooser and SECURITY.md must name the same
private reporting route. The README carries the Scorecard badge, and no Best
Practices badge until bestpractices.dev has assigned a project number. The
awesome-list drafts are public copy in the owner's name.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import add_best_practices_badge as badge  # noqa: E402

RULESET = REPO / ".github" / "ruleset-main.json"
ISSUE_CONFIG = REPO / ".github" / "ISSUE_TEMPLATE" / "config.yml"
ADVISORY_FORM = "https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new"
DRAFTS = REPO / "launch" / "awesome-list-prs"

#: Workflows that push to the default branch with GITHUB_TOKEN. Step A must not
#: carry a rule that refuses their pushes.
_BOT_PUSHERS = (
    "sync-rule-count.yml",
    "coverage-page.yml",
    "badge-ox-coverage.yml",
    "sync-repo-metadata.yml",
)


def _ruleset() -> dict:
    return json.loads(RULESET.read_text(encoding="utf-8"))


def test_ruleset_step_a_blocks_force_push_and_deletion_only() -> None:
    data = _ruleset()
    assert data["target"] == "branch"
    assert data["enforcement"] == "active"
    assert data["conditions"]["ref_name"] == {"include": ["~DEFAULT_BRANCH"], "exclude": []}
    assert sorted(rule["type"] for rule in data["rules"]) == ["deletion", "non_fast_forward"]
    assert data["bypass_actors"] == []


def test_ruleset_step_a_still_lets_the_bot_workflows_push() -> None:
    """A pull-request or status-check rule refuses a direct push, the bots' too.

    Step B adds them once these workflows open pull requests instead. If this
    fails because one of them now opens a PR, drop it from `_BOT_PUSHERS`.
    """
    blocking = {"pull_request", "required_status_checks", "required_deployments",
                "required_signatures", "update", "creation"}
    assert not blocking & {rule["type"] for rule in _ruleset()["rules"]}
    for name in _BOT_PUSHERS:
        text = (REPO / ".github" / "workflows" / name).read_text(encoding="utf-8")
        assert "git push" in text, f"{name} no longer pushes; Step B may be ready"


def test_issue_chooser_sends_security_reports_to_the_private_form() -> None:
    config = yaml.safe_load(ISSUE_CONFIG.read_text(encoding="utf-8"))
    assert config["blank_issues_enabled"] is True
    urls = [link["url"] for link in config["contact_links"]]
    assert urls[0] == ADVISORY_FORM, "the security route should be the chooser's first link"
    for link in config["contact_links"]:
        assert set(link) == {"name", "url", "about"}
        assert all(isinstance(v, str) and v.strip() for v in link.values())


def test_security_policy_names_the_same_route() -> None:
    policy = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    assert ADVISORY_FORM in policy
    assert "Do not open a public GitHub issue" in policy
    bug_template = (REPO / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").read_text(encoding="utf-8")
    assert ADVISORY_FORM in bug_template


def test_readme_has_the_scorecard_badge_where_the_badge_script_finds_it() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "https://api.scorecard.dev/projects/github.com/sattyamjjain/agent-audit-kit/badge" in readme
    assert badge.SCORECARD_LINE.search(readme)


def test_readme_has_no_best_practices_badge_without_a_project_number() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for project in re.findall(r"bestpractices\.dev/(?:en/)?projects/([^/\"'\s)]+)", readme):
        assert project.isdigit(), f"Best Practices badge with a placeholder project: {project!r}"


def test_badge_script_adds_the_badge_after_scorecard_once() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    once = badge.add_badge(readme, 4321)
    lines = once.splitlines()
    at = next(i for i, line in enumerate(lines) if badge.SCORECARD_LINE.match(line))
    assert lines[at + 1].strip() == badge.badge_html(4321)
    assert lines[at + 1].startswith("  <a ")
    assert badge.add_badge(once, 4321) == once
    assert badge.add_badge(once, 99) == once


def test_badge_script_refuses_a_bad_number_or_a_readme_without_scorecard() -> None:
    with pytest.raises(ValueError):
        badge.add_badge("<p>\n  <a href=\"https://scorecard.dev/viewer/?uri=github.com/sattyamjjain/agent-audit-kit\"></a>\n", 0)
    with pytest.raises(ValueError):
        badge.add_badge("no badges here\n", 12)


def test_badge_script_writes_the_file(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text((REPO / "README.md").read_text(encoding="utf-8"), encoding="utf-8")
    assert badge.main(["7", "--readme", str(readme)]) == 0
    assert badge.badge_html(7) in readme.read_text(encoding="utf-8")
    plain = tmp_path / "plain.md"
    plain.write_text("nothing\n", encoding="utf-8")
    assert badge.main(["7", "--readme", str(plain)]) == 2
    assert plain.read_text(encoding="utf-8") == "nothing\n"


def _drafts() -> list[Path]:
    return sorted(DRAFTS.glob("*.md"))


def test_each_awesome_list_draft_names_its_target_and_the_rule_it_read() -> None:
    drafts = _drafts()
    assert {d.stem for d in drafts} == {
        "ottosulin-awesome-ai-security",
        "puliczek-awesome-mcp-security",
        "punkpeye-awesome-mcp-servers",
    }
    for draft in drafts:
        text = draft.read_text(encoding="utf-8")
        owner, _, name = draft.stem.partition("-")
        assert re.search(rf"https://github\.com/{owner}/{name}", text, re.I), draft.name
        assert re.search(r"read on \d{4}-\d{2}-\d{2} \([^)]*commit [0-9a-f]{12}\)", text), (
            f"{draft.name} should say when its contribution rule was read, and at which commit"
        )


@pytest.mark.parametrize(
    "path",
    [*sorted((REPO / "launch" / "awesome-list-prs").glob("*.md")), REPO / "launch" / "community-seeds.md"],
    ids=lambda p: p.name,
)
def test_paste_blocks_carry_no_dashes_or_bold(path: Path) -> None:
    """Paste-ready text goes out in the owner's name; these are the plainest tells."""
    blocks = re.findall(r"```paste\n(.*?)```", path.read_text(encoding="utf-8"), re.S)
    for block in blocks:
        assert "—" not in block and "–" not in block, f"dash in {path.name}: {block[:60]!r}"
        assert "**" not in block, f"bold in {path.name}: {block[:60]!r}"
