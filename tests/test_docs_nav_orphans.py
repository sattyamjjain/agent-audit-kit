"""Every top-level docs page is reachable from the site's navigation, or says why not.

docs/llm-scan.md, the page that explains the one scan option that sends tool
text to a model provider, was built and published but linked from no nav entry,
so a reader of the site could reach it only through the CLI reference. A page is
in the nav, in mkdocs.yml's `exclude_docs`, or in `NOT_IN_NAV` with a reason.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
MKDOCS = REPO_ROOT / "mkdocs.yml"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from nav_liveness import nav_sources  # noqa: E402

#: Top-level pages kept out of the nav on purpose.
NOT_IN_NAV: dict[str, str] = {
    "comparison.md": "moved stub: points at comparisons.md, kept so old links still land",
    "comparison-gitlab-agentic-sast.md": "moved stub: points at comparisons.md, kept so old links still land",
    "DISTRIBUTION-CHECKLIST.md": "maintainer launch checklist, not user documentation",
}


def _nav() -> set[str]:
    return set(nav_sources(MKDOCS.read_text(encoding="utf-8")))


def _excluded() -> set[str]:
    config = yaml.safe_load(MKDOCS.read_text(encoding="utf-8"))
    return {line.strip().lstrip("/") for line in (config.get("exclude_docs") or "").splitlines() if line.strip()}


def test_every_top_level_docs_page_is_in_nav_or_excused() -> None:
    pages = sorted(p.name for p in DOCS.glob("*.md"))
    assert len(pages) > 20, f"found suspiciously few docs pages: {pages}"
    nav, excluded = _nav(), _excluded()
    orphans = [p for p in pages if p not in nav and p not in excluded and p not in NOT_IN_NAV]
    assert not orphans, (
        f"docs pages no nav entry reaches: {orphans}. Add each to mkdocs.yml `nav`, or to "
        "NOT_IN_NAV here with the reason it stays out."
    )


def test_not_in_nav_names_real_pages_that_are_really_out_of_the_nav() -> None:
    nav = _nav()
    for page in NOT_IN_NAV:
        assert (DOCS / page).is_file(), f"NOT_IN_NAV names {page}, which no longer exists"
        assert page not in nav, f"{page} is in the nav now; drop it from NOT_IN_NAV"


def test_llm_scan_and_roadmap_pages_are_in_the_nav() -> None:
    nav = _nav()
    assert "llm-scan.md" in nav
    assert "roadmap.md" in nav
