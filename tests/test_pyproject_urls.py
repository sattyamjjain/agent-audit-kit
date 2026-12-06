"""PyPI's sidebar links lead where their labels say.

`Documentation` pointed at the GitHub Pages root, which serves the MCP Security
Index, and `Homepage` at the repository, so a reader on PyPI had no link to the
docs site. Every github.io URL in `[project.urls]` must now be the Index root or
a page under `/docs/` that has a source file.
"""

from __future__ import annotations

import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
PAGES = "https://sattyamjjain.github.io/agent-audit-kit/"


def _urls() -> dict[str, str]:
    with (REPO_ROOT / "pyproject.toml").open("rb") as fh:
        return tomllib.load(fh)["project"]["urls"]


def test_documentation_and_homepage_point_at_the_docs_site() -> None:
    urls = _urls()
    assert urls["Documentation"].startswith(PAGES + "docs/")
    assert urls["Homepage"] == PAGES + "docs/"
    assert urls["MCP Security Index"] == PAGES


def test_every_pages_url_is_the_index_root_or_a_docs_page_with_a_source() -> None:
    checked = 0
    for label, url in _urls().items():
        if not url.startswith(PAGES):
            assert "github.io" not in url, f"{label} links to another Pages site: {url}"
            continue
        checked += 1
        path = url[len(PAGES):]
        if path == "":
            continue
        assert path.startswith("docs/"), f"{label}: nothing publishes {url}"
        page = path[len("docs/"):].strip("/")
        if page:
            assert (DOCS / f"{page}.md").is_file() or (DOCS / page / "index.md").is_file(), (
                f"{label}: {url} has no source page under docs/"
            )
    assert checked >= 3


def test_console_classifier_is_declared() -> None:
    with (REPO_ROOT / "pyproject.toml").open("rb") as fh:
        classifiers = tomllib.load(fh)["project"]["classifiers"]
    assert "Environment :: Console" in classifiers
