"""Pages that describe other projects state one parseable review date.

`scripts/check_reviewed_dates.py --check` fails once such a page is older than
its limit, but only on link-check.yml's weekly cron: a pull request or a tag
must not turn red because a date passed (a date-dependent test kept 0.6.32 off
PyPI). This file checks the half that does not depend on today, and the
arithmetic of the other half against fixed days.
"""

from __future__ import annotations

import datetime as dt
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "check_reviewed_dates.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_reviewed_dates as crd  # noqa: E402


def _reviewed(rel: str) -> dt.date:
    date, problems = crd.review_date((REPO_ROOT / rel).read_text(encoding="utf-8"))
    assert date is not None and not problems, f"{rel}: {problems}"
    return date


def test_every_listed_page_states_one_parseable_review_date() -> None:
    assert crd.REVIEWED_PAGES, "no page is listed, so nothing is checked"
    for rel, limit in crd.REVIEWED_PAGES.items():
        assert limit > 0
        _reviewed(rel)


def test_check_passes_inside_the_limit_and_fails_one_day_past_it() -> None:
    for rel, limit in crd.REVIEWED_PAGES.items():
        reviewed = _reviewed(rel)
        assert crd.check(reviewed + dt.timedelta(days=limit)) == 0
        assert crd.check(reviewed + dt.timedelta(days=limit + 1)) == 1


def test_the_command_line_exits_by_the_same_rule() -> None:
    rel, limit = next(iter(crd.REVIEWED_PAGES.items()))
    late = (_reviewed(rel) + dt.timedelta(days=limit + 1)).isoformat()
    failed = subprocess.run([sys.executable, str(SCRIPT), "--check", "--today", late],
                            capture_output=True, text=True)
    assert failed.returncode == 1, failed.stdout + failed.stderr
    assert "last reviewed" in failed.stdout
    ok = subprocess.run([sys.executable, str(SCRIPT), "--check", "--today", _reviewed(rel).isoformat()],
                        capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr


def test_two_review_dates_on_one_page_are_refused() -> None:
    """The page once carried three dates that drifted apart; any second one fails."""
    date, problems = crd.review_date("**Reviewed 2026-12-06.** ...\n\nReviewed 2026-09-16 (footer).\n")
    assert date is None
    assert "more than one review date" in problems[0]


def test_a_page_without_the_bold_line_is_refused() -> None:
    date, problems = crd.review_date("Reviewed 2026-12-06 somewhere in a footer.\n")
    assert date is None and problems
