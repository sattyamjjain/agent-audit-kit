"""The README is machine-written in places. This is the contract.

Several daily jobs write into README.md: `sync_rule_count.py`,
`sync_scanner_count.py`, `sync_fp_badge.py`, `gen_owasp_coverage.py` and
`index_cadence.py`. Each looks for a specific HTML-comment marker. A prose edit
that drops one takes the corresponding number out of automation.

Most of those writers fail loudly on a missing marker. **`gen_owasp_coverage.py`
does not** — `scripts/gen_owasp_coverage.py` returns False and writes nothing if
its markers are absent, it has no `--check` mode, and its tests only assert the
module exits 0. Losing that marker would freeze the OWASP coverage table with
nothing to notice, which is the same failure class as the release-time latency
guard fixed in 0.5.2.

So the markers are asserted here rather than trusted to care.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).parent.parent
README = REPO / "README.md"


def _text() -> str:
    return README.read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Markers the daily jobs write into
# --------------------------------------------------------------------------

# (open marker, closing family). The writer for each is named in the docstring.
_SCALAR_MARKERS = [
    "rule-count:total",
    "scanner-count:total",
    "test-count:total",
    "fix-recipe-coverage:count",
    "fix-recipe-coverage:pct",
    "report:corpus",
    "report:noauth-pct",
    "report:noauth-n",
    "report:inline-auth-pct",
    "report:inline-auth-n",
    "report:inline-auth-d",
]


@pytest.mark.parametrize("marker", _SCALAR_MARKERS)
def test_scalar_marker_is_present_and_well_formed(marker: str) -> None:
    family = marker.split(":")[0]
    pattern = re.escape(f"<!-- {marker} -->") + r".*?" + re.escape(f"<!-- /{family} -->")
    assert re.search(pattern, _text(), re.S), (
        f"README lost the {marker!r} marker. `scripts/sync_rule_count.py` writes "
        "that number; without the marker the figure stops updating."
    )


def test_test_count_names_what_it_counts() -> None:
    """The marker counts `test_*` functions, so the README has to say so.

    `scripts/sync_rule_count.py` counts test functions from the AST on purpose:
    pytest's collected total moves with parametrisation, skips and plugins, and
    differs between machines. A test gate prints that collected total, which is
    larger ("2908 passed" beside "2,537 tests"), and under the noun "tests" the
    two read as drift. The noun after the marker names what the number counts.
    """
    m = re.search(r"<!--\s*/test-count\s*-->\s*([a-z]+(?: [a-z]+)?)", _text())
    assert m is not None, "README lost the test-count marker"
    assert m.group(1) == "test functions", (
        f"README says {m.group(1)!r} after the test-count marker; the number counts "
        "`test_*` functions, not collected pytest cases, so the noun must be "
        "'test functions'."
    )


@pytest.mark.parametrize(
    "block_open,block_close,writer",
    [
        ("<!-- owasp-coverage:start -->", "<!-- owasp-coverage:end -->", "gen_owasp_coverage.py"),
        ("<!-- fp-badge -->", "<!-- /fp-badge -->", "sync_fp_badge.py"),
        ("<!-- index-cadence -->", "<!-- /index-cadence -->", "index_cadence.py"),
    ],
)
def test_block_marker_is_present(block_open: str, block_close: str, writer: str) -> None:
    text = _text()
    assert block_open in text and block_close in text, (
        f"README lost {block_open}. `scripts/{writer}` writes that block."
    )


def test_owasp_coverage_marker_specifically() -> None:
    """Called out on its own because this is the one that fails silently.

    `gen_owasp_coverage.py` returns False and writes nothing when the marker is
    absent, and has no --check mode to catch it afterwards.
    """
    text = _text()
    assert "<!-- owasp-coverage:start -->" in text
    assert "<!-- owasp-coverage:end -->" in text
    body = text.split("<!-- owasp-coverage:start -->")[1].split("<!-- owasp-coverage:end -->")[0]
    assert "ASI01" in body, "the OWASP block is present but empty"


def test_every_category_has_a_count_marker() -> None:
    """One marker per Category enum member, or a category silently stops counting."""
    from agent_audit_kit.models import Category

    found = set(re.findall(r"<!-- category-count:([A-Z0-9_]+) -->", _text()))
    expected = {c.name for c in Category}
    assert expected <= found, f"README has no count marker for: {sorted(expected - found)}"


# --------------------------------------------------------------------------
# Counts stated in prose must be stated in a phrasing the guard matches
# --------------------------------------------------------------------------


def test_stated_counts_use_a_guarded_phrasing() -> None:
    """`check_counts.py` only checks counts written one of its known ways.

    A count phrased any other way is never looked at and rots while the guard
    reports clean — the documented `registered scanners` failure. So any count
    key the README talks about has to be matched by at least one pattern.
    """
    import scripts.check_counts as cc

    text = _text()
    matched = {key for pat, key in cc.PATTERNS for _ in pat.finditer(text)}
    # Rules and scanners are stated only inside generated markers, which are a
    # stronger guarantee than a prose pattern, so they are not required here.
    for key in ("commands", "frameworks", "categories", "platforms"):
        assert key in matched, (
            f"README states no {key!r} count in a phrasing check_counts.py "
            "matches. Reuse a guarded phrasing or add one to its PATTERNS."
        )


# --------------------------------------------------------------------------
# The README is also the PyPI long_description
# --------------------------------------------------------------------------


def test_readme_has_no_relative_links() -> None:
    """`pyproject.toml` sets `readme = "README.md"`.

    PyPI renders it verbatim and does not resolve repository-relative paths, so
    a relative link is a broken link on the page where people decide whether to
    install. There were 42 of them before 0.6.3.
    """
    relative = re.findall(r"\]\((?!https?://|#)([^)]+)\)", _text())
    assert not relative, f"relative links break on PyPI: {sorted(set(relative))[:10]}"
    # HTML too: the false-positive badge's <a href> was relative until 0.6.34,
    # and the markdown pattern above never looked at it.
    html = re.findall(r'(?:href|src)="(?!https?://|#)([^"]+)"', _text())
    assert not html, f"relative href/src break on PyPI: {sorted(set(html))[:10]}"


def test_pyproject_still_points_at_this_readme() -> None:
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert 'readme = "README.md"' in text


# --------------------------------------------------------------------------
# Length budget
# --------------------------------------------------------------------------


def test_readme_stays_scannable() -> None:
    """A budget, not a style rule.

    The README reached 7,056 words, against a 2026 median of 800-1,500 and a
    reader who decides in under thirty seconds. The cap is deliberately well
    above the target so ordinary additions are fine; crossing it means content
    belongs in `docs/`, which the nav now reaches.
    """
    words = len(_text().split())
    assert words <= 2500, (
        f"README is {words} words. Move a section to docs/ and link it rather "
        "than trimming meaning out of the front page."
    )


def test_quick_start_is_near_the_top() -> None:
    """A reader decides in seconds; runnable code has to be in the first screen."""
    lines = _text().splitlines()
    idx = next((i for i, line in enumerate(lines) if line.startswith("## Quick start")), None)
    assert idx is not None, "README lost its Quick start section"
    assert idx < 40, f"Quick start is at line {idx + 1}; it was at line 69 before 0.6.3"


# --------------------------------------------------------------------------
# Docs the README links to must exist
# --------------------------------------------------------------------------


def test_every_docs_site_link_has_a_source_page() -> None:
    """A 404 from the front page is worse than a missing link."""
    # Docs are linked as GitHub blob URLs, not mkdocs-site URLs. The GitHub
    # Pages origin serves the MCP Security Index, and no workflow runs mkdocs,
    # so `…github.io/agent-audit-kit/getting-started/` is a 404 today -- as the
    # link check proved when this README first used that form.
    blob = "https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/"
    pages = set(re.findall(re.escape(blob) + r"([A-Za-z0-9_./-]+\.md)", _text()))
    assert pages, "README links to no docs page at all"
    for page in pages:
        assert (REPO / "docs" / page).is_file(), (
            f"README links to docs/{page} which does not exist"
        )


def test_every_raw_main_url_names_a_file_in_the_tree() -> None:
    """The demo GIF is served from this repository, not a third-party host.

    It was an asciinema.org SVG until 0.6.33, which GitHub's image proxy could
    not fetch, so the README showed a broken image. A raw URL works on GitHub
    and on PyPI; lychee skips it because it 404s until a PR merges, so this
    checks it against the working tree instead.
    """
    raw = "https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/"
    paths = set(re.findall(re.escape(raw) + r"([A-Za-z0-9_./-]+)", _text()))
    assert "docs/assets/demo.gif" in paths, "README lost its demo GIF"
    for path in paths:
        assert (REPO / path).is_file(), f"README points at {path}, which does not exist"


def test_no_animation_plays_by_itself() -> None:
    """WCAG 2.2.2: the README shows a still, and the reader opens the animation."""
    assert not re.findall(r"<img[^>]*\.gif", _text()) and not re.findall(r"!\[[^\]]*\]\([^)]*\.gif", _text())


def test_demo_is_not_hosted_on_asciinema() -> None:
    assert "asciinema.org" not in _text()


#: Paths that really are served under the Pages origin. The root is the MCP
#: Security Index; `docs/` is the MkDocs site, built and staged by
#: `mcp-security-index.yml` and checked daily by link-check.yml's `nav-liveness`
#: job. Anything else under that origin is a page nothing publishes.
_PUBLISHED_PAGES_ORIGIN_PREFIXES = {"docs", "data"}


def test_readme_does_not_link_to_an_unpublished_page_on_the_pages_origin() -> None:
    """`sattyamjjain.github.io/agent-audit-kit/` serves two things, not any path.

    This used to assert that *every* `…/<page>/` URL under that origin 404s, on
    the stated grounds that "no workflow runs mkdocs". That was wrong, and wrong
    in the direction that keeps a working thing hidden: `mcp-security-index.yml`
    has been running `mkdocs build` and staging the result at `/docs/` all along
    — verified live, 200, with all nav entries served. The belief outlived the
    condition, and this test was holding it in place by failing anyone who
    linked to the docs.

    The invariant worth keeping is narrower: do not link to a path under that
    origin that nothing publishes.
    """
    bad = [
        segment
        for segment in re.findall(
            r"https://sattyamjjain\.github\.io/agent-audit-kit/([a-z0-9-]+)/(?=[)\s\]])",
            _text(),
        )
        if segment not in _PUBLISHED_PAGES_ORIGIN_PREFIXES
    ]
    assert not bad, (
        f"these link to a path nothing publishes on the Pages origin: "
        f"{sorted(set(bad))}"
    )


def test_every_mkdocs_nav_target_exists() -> None:
    """A nav target is a file in docs/, or one the MkDocs hook publishes.

    `scripts/mkdocs_hooks.py` adds `research/state-of-mcp-2026/` to the build
    from where those files already live, so they are legitimate nav targets
    without existing under docs/ — which is the point: they are not copied.
    """
    text = (REPO / "mkdocs.yml").read_text(encoding="utf-8")
    nav = text[text.index("nav:"):text.index("markdown_extensions:")]
    targets = re.findall(r":\s*([A-Za-z0-9_./-]+\.md)\s*$", nav, re.M)
    assert targets, "mkdocs nav has no page targets"
    missing = [
        t for t in targets
        if not (REPO / "docs" / t).is_file() and not (REPO / t).is_file()
    ]
    assert not missing, f"mkdocs nav points at missing pages: {missing}"


# --------------------------------------------------------------------------
# Surfaces outside the count guard's original scope
# --------------------------------------------------------------------------


def test_funding_manifest_counts_are_current() -> None:
    """`funding.json` is published prose that no guard could see.

    `scripts/check_counts.py` was scoped to tracked `*.md`, because that is
    where prose lives. `funding.json`'s `description` is a paragraph of prose
    inside a JSON string, published to FLOSS/fund via
    `.well-known/funding-manifest-urls`. On 2026-09-12 it claimed "332 rules"
    and "12 compliance frameworks" against a live 348 and 14 — drifted by 16
    rules with every guard reporting clean, because none of them looked at it.
    """
    import json

    from agent_audit_kit import RULE_COUNT
    from agent_audit_kit.output.frameworks import FRAMEWORK_COUNT

    text = (REPO / "funding.json").read_text(encoding="utf-8")
    json.loads(text)  # it must also stay valid JSON
    assert f"{RULE_COUNT} rules" in text, "funding.json states a stale rule count"
    assert f"{FRAMEWORK_COUNT} compliance frameworks" in text


def test_count_guard_sees_non_markdown_surfaces() -> None:
    """The extension that makes the assertion above enforceable rather than
    a one-off correction."""
    import scripts.check_counts as cc

    assert "funding.json" in cc.EXTRA_TRACKED_FILES


def test_rules_across_categories_phrasing_is_guarded() -> None:
    """Two numbers in one sentence, one of them guarded, is still a blind spot.

    `N rules across M categories` had a pattern for M and none for N.
    """
    import scripts.check_counts as cc

    probe = "332 rules across 14 categories"
    keys = {key for pat, key in cc.PATTERNS for _ in pat.finditer(probe)}
    assert any("rules" in k for k in keys), (
        "the rules count in 'N rules across M categories' matches no pattern"
    )


def test_security_policy_names_the_current_major_minor() -> None:
    """A security policy is the wrong place to be two minor versions stale."""
    from agent_audit_kit import __version__

    major_minor = ".".join(__version__.split(".")[:2])
    text = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    assert f"{major_minor}.x" in text, (
        f"SECURITY.md does not name the current {major_minor}.x line; it said "
        "0.3.x at v0.6.3"
    )


def test_contributing_does_not_tell_people_to_hand_edit_generated_docs() -> None:
    """`docs/rules.md`'s rule table sits between BEGIN/END rules-summary markers
    written by `sync_rule_count.py`. A contributor following the old step 5
    would edit it by hand and have the next sync overwrite the work."""
    text = (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "Update `docs/rules.md` with the new rule." not in text
    assert "sync_rule_count.py" in text
