"""The repository-control files say what the owner steps rely on.

`.github/ruleset-main.json` (Step A) and `.github/ruleset-main-step-b.json` are
applied by hand (`launch/repo-controls.md`), so nothing in CI would notice a
rule in Step A that refuses a push, or a Step B status check that no CI job
reports, which would block every pull request. Step B is safe only because the
bot workflows open pull requests instead of pushing to `main`
(`tests/test_bot_workflows.py`). The issue chooser and SECURITY.md must name the same
private reporting route. The README carries the Scorecard badge, and the Best
Practices badge for the number bestpractices.dev assigned (17948). The
awesome-list drafts are public copy in the owner's name.
"""

from __future__ import annotations

import itertools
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
RULESET_B = REPO / ".github" / "ruleset-main-step-b.json"
CI = REPO / ".github" / "workflows" / "ci.yml"
#: GitHub Actions' app id: a required check must come from it, not from any app
#: that posts a status with the same name.
GITHUB_ACTIONS_APP = 15368
ISSUE_CONFIG = REPO / ".github" / "ISSUE_TEMPLATE" / "config.yml"
ADVISORY_FORM = "https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new"
DRAFTS = REPO / "launch" / "awesome-list-prs"

#: Rule types that refuse a direct push to the branch.
_REFUSE_A_PUSH = {"pull_request", "required_status_checks", "required_deployments",
                  "required_signatures", "update", "creation"}


def _ruleset(path: Path = RULESET) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_ruleset_step_a_blocks_force_push_and_deletion_only() -> None:
    data = _ruleset()
    assert data["target"] == "branch"
    assert data["enforcement"] == "active"
    assert data["conditions"]["ref_name"] == {"include": ["~DEFAULT_BRANCH"], "exclude": []}
    assert sorted(rule["type"] for rule in data["rules"]) == ["deletion", "non_fast_forward"]
    assert data["bypass_actors"] == []


def test_ruleset_step_a_refuses_no_push() -> None:
    """Step A stays live until a bot pull request has flowed (repo-controls step 6)."""
    assert not _REFUSE_A_PUSH & {rule["type"] for rule in _ruleset()["rules"]}


# The job conditions that still report on every pull request: test-os skips pushes to
# main, and "Timing tests" runs after its parts whatever they concluded, unless a newer
# push cancelled the run, which then needs no check.
_ON_PULL_REQUESTS = {"github.event_name == 'pull_request'", "${{ !cancelled() }}"}


def _pull_request_check_names() -> set[str]:
    """The check-run names ci.yml reports on a pull request, as GitHub forms them:
    the job's name, or its key, then the matrix values in parentheses."""
    ci = yaml.safe_load(CI.read_text(encoding="utf-8"))
    triggers = ci.get(True, ci.get("on"))  # PyYAML reads the bare key `on` as True
    assert "pull_request" in triggers, "ci.yml no longer runs on pull requests"
    names = set()
    for key, job in ci["jobs"].items():
        if "if" in job and job["if"] not in _ON_PULL_REQUESTS:
            continue  # may be skipped on a pull request, so it cannot be required
        matrix = (job.get("strategy") or {}).get("matrix") or {}
        assert not {"include", "exclude"} & set(matrix), (
            f"ci.yml job {key} uses matrix include/exclude; teach this helper those names"
        )
        for combo in itertools.product(*matrix.values()):
            name = str(job.get("name", key))
            for dim, value in zip(matrix, combo):
                name = name.replace("${{ matrix.%s }}" % dim, str(value))
            if combo and "${{" not in str(job.get("name", "")):
                name += " (" + ", ".join(str(v) for v in combo) + ")"
            names.add(name)
    return names


def test_ruleset_step_b_is_step_a_plus_pull_requests_and_checks() -> None:
    a, b = _ruleset(), _ruleset(RULESET_B)
    assert {k: v for k, v in b.items() if k != "rules"} == {k: v for k, v in a.items() if k != "rules"}
    assert b["rules"][: len(a["rules"])] == a["rules"]
    added = {rule["type"]: rule["parameters"] for rule in b["rules"][len(a["rules"]):]}
    assert sorted(added) == ["pull_request", "required_status_checks"]
    review = added["pull_request"]
    assert review["required_approving_review_count"] == 0, "a solo maintainer cannot approve his own PR"
    assert review["require_code_owner_review"] is False
    assert added["required_status_checks"]["strict_required_status_checks_policy"] is False


def test_ruleset_step_b_requires_only_checks_ci_reports_on_a_pull_request() -> None:
    """A required check nothing reports blocks every merge, so each must be a ci.yml job."""
    rule = next(r for r in _ruleset(RULESET_B)["rules"] if r["type"] == "required_status_checks")
    checks = rule["parameters"]["required_status_checks"]
    assert all(check["integration_id"] == GITHUB_ACTIONS_APP for check in checks)
    required = {check["context"] for check in checks}
    reported = _pull_request_check_names()
    assert required <= reported, f"no ci.yml job reports {sorted(required - reported)}"
    jobs = yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]
    legs = {f"test ({v})" for v in jobs["test"]["strategy"]["matrix"]["python-version"]}
    os_legs = {
        jobs["test-os"]["name"].replace("${{ matrix.os }}", os_label)
        for os_label in jobs["test-os"]["strategy"]["matrix"]["os"]
    }
    gates = {jobs[key]["name"] for key in ("counts", "timing-result", "reports")}
    assert legs | os_legs | gates <= required, "every test leg, the timing result, reports and counts gate"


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


def test_security_policy_states_the_evidence_a_report_needs() -> None:
    """A report names what it was tested on, gives an input that reproduces it and was
    checked by a person; AI help is welcome on those terms. A stated limitation is not a
    vulnerability, and a false negative needs a file that should fire (LFD126, C20)."""
    policy = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    for phrase in (
        "commit",
        "the exact command",
        "A person must have run",
        "written with AI help are welcome",
        "stated limitation",
        "should fire",
    ):
        assert phrase in policy, f"SECURITY.md no longer says {phrase!r}"


def test_readme_has_the_scorecard_badge_where_the_badge_script_finds_it() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "https://api.scorecard.dev/projects/github.com/sattyamjjain/agent-audit-kit/badge" in readme
    assert badge.SCORECARD_LINE.search(readme)


def test_readme_has_no_best_practices_badge_without_a_project_number() -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for project in re.findall(r"bestpractices\.dev/(?:en/)?projects/([^/\"'\s)]+)", readme):
        assert project.isdigit(), f"Best Practices badge with a placeholder project: {project!r}"


def _readme_before_the_badge() -> str:
    """The README as it was before the badge, which the script tests start from."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    return "".join(
        line for line in readme.splitlines(keepends=True) if not badge.EXISTING_BADGE.search(line)
    )


def test_readme_has_the_best_practices_badge_for_project_17948() -> None:
    """The project earned the passing badge on 2026-12-10 as bestpractices.dev project 17948."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert readme.count(badge.badge_html(17948)) == 1


def test_badge_script_adds_the_badge_after_scorecard_once() -> None:
    readme = _readme_before_the_badge()
    assert badge.add_badge(readme, 17948) == (REPO / "README.md").read_text(encoding="utf-8")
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
    readme.write_text(_readme_before_the_badge(), encoding="utf-8")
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
