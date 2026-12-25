"""`aak scan --format html`: one self-contained page, escaped and accessible (output/html_report.py).

What is checked here: the page loads and runs nothing (no script, no external
stylesheet, font or image, a CSP that forbids both); every text from the scan is
escaped, with HTML and script planted in each finding field; the structure WCAG
2.2 AA asks of it (lang, landmarks, one h1 and no skipped heading level, a
caption and scoped headers on every table, a labelled keyboard-reachable scroll
region around each wide table, severity as text); the contrast of every text and
focus colour pair in both palettes, computed with WCAG's formula; and that the
absolute project path never appears.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, ScanResult, Severity, Suppression
from agent_audit_kit.output import html_report
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples" / "vulnerable-configs"
STARTED = datetime(2026, 12, 7, 9, 30, 0, tzinfo=timezone.utc)
PLANT = "<script>alert(1)</script>"
VOID = {"meta", "link", "br", "img", "input", "hr", "col", "source", "wbr", "area", "base", "embed", "track"}


class _Tree(HTMLParser):
    """Every start tag with its attributes and the open tags around it; fails on
    an end tag that does not close the innermost open element."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.tags: list[tuple[str, dict[str, str], tuple[str, ...]]] = []
        self.text_in: dict[str, list[str]] = {}
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}, tuple(self.stack)))
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}, tuple(self.stack)))

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> closes {self.stack[-1:] or 'nothing'}")
            return
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        for tag in self.stack:
            self.text_in.setdefault(tag, []).append(data)


def _parse(page: str) -> _Tree:
    tree = _Tree()
    tree.feed(page)
    tree.close()
    assert tree.errors == [] and tree.stack == [], (tree.errors, tree.stack)
    return tree


def _render(result: ScanResult, root: Path | None = None, **kwargs: object) -> str:
    return html_report.format_results(result, project_root=root, started=STARTED, **kwargs)  # type: ignore[arg-type]


@pytest.fixture(scope="module")
def examples_page() -> str:
    return _render(run_scan(EXAMPLES), EXAMPLES, fail_on="high")


# --- Loads nothing, runs nothing ----------------------------------------------------------


def test_the_page_loads_and_runs_nothing(examples_page: str) -> None:
    lowered = examples_page.lower()
    assert "<script" not in lowered
    assert "<link" not in lowered
    assert "<iframe" not in lowered and "<object" not in lowered and "<embed" not in lowered
    assert not re.search(r"\bsrc\s*=", lowered)
    css = lowered.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "@import" not in css and "url(" not in css and "@font-face" not in css
    assert not re.search(r"\son[a-z]+\s*=", lowered), "no inline event handler"
    hrefs = [attrs["href"] for tag, attrs, _ in _parse(examples_page).tags if tag == "a"]
    assert hrefs and all(h.startswith(("#", "https://")) for h in hrefs)


def test_the_csp_comes_first_and_forbids_fetches_and_scripts(examples_page: str) -> None:
    tags = _parse(examples_page).tags
    metas = [attrs for tag, attrs, _ in tags if tag == "meta"]
    assert metas[0] == {"charset": "utf-8"}
    assert metas[1] == {"http-equiv": "Content-Security-Policy", "content": html_report.CSP}
    policy = dict(part.strip().split(" ", 1) for part in html_report.CSP.split(";"))
    assert policy["default-src"] == "'none'"
    assert policy["style-src"] == "'unsafe-inline'"
    assert "script-src" not in policy  # default-src 'none' covers it


# --- Escaping -------------------------------------------------------------------------------


def _planted() -> ScanResult:
    hostile = Finding(
        rule_id=f"AAK-NOT-REGISTERED-{PLANT}", title=f"title {PLANT}", description=f"desc {PLANT}",
        severity=Severity.HIGH, category=Category.MCP_CONFIG, file_path=f'x"><img src=x onerror=alert(1)>{PLANT}',
        line_number=3, evidence=f"{PLANT} & <b>bold</b> \"quoted\" 'single'", remediation=f"fix {PLANT}",
        cve_references=[f"CVE-{PLANT}"],
    )
    waived = make_finding("AAK-TRANSPORT-001", f"w/{PLANT}.json", PLANT, 1)
    waived.suppression = Suppression("waiver", "accepted", f"why {PLANT}", "cfg", owner=PLANT, expires="2027-01-01")
    record = make_finding("AAK-INTERNAL-SCANNER-FAIL", "<scanner>", f"scanner='x' error={PLANT}")
    return ScanResult(findings=[hostile, make_finding("AAK-TRANSPORT-001", ".mcp.json", PLANT, 2), record],
                      suppressed=[waived])


def test_every_planted_field_is_escaped() -> None:
    page = _render(_planted(), fail_on="high")
    assert PLANT not in page
    assert "<img" not in page and "<b>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "onerror=alert(1)&gt;" in page  # the text is there, inert
    tree = _parse(page)
    assert {tag for tag, _, _ in tree.tags} <= {
        "html", "head", "meta", "title", "style", "body", "a", "header", "p", "h1", "h2", "h3", "nav", "ul",
        "li", "main", "div", "section", "table", "caption", "thead", "tbody", "tr", "th", "td", "span", "code",
        "time", "details", "summary", "dl", "dt", "dd", "pre", "footer",
    }


def test_an_unregistered_rule_id_gets_no_link() -> None:
    page = _render(_planted())
    hrefs = [attrs["href"] for tag, attrs, _ in _parse(page).tags if tag == "a"]
    assert not any("NOT-REGISTERED" in h for h in hrefs)
    assert any(h.endswith("/rules/AAK-TRANSPORT-001/") for h in hrefs)


# --- Structure (WCAG 2.2 AA) ------------------------------------------------------------------


def test_language_landmarks_and_skip_link(examples_page: str) -> None:
    tree = _parse(examples_page)
    tags = [(tag, attrs) for tag, attrs, _ in tree.tags]
    assert ("html", {"lang": "en"}) in tags
    names = [tag for tag, _ in tags]
    for landmark in ("header", "nav", "main", "footer"):
        assert names.count(landmark) == 1, landmark
    skip = next(attrs for tag, attrs in tags if tag == "a")
    assert skip["href"] == "#main" and skip.get("class") == "skip-link"
    main = next(attrs for tag, attrs in tags if tag == "main")
    assert main["id"] == "main"
    nav = next(attrs for tag, attrs in tags if tag == "nav")
    assert nav.get("aria-label")
    assert "".join(tree.text_in["title"]).startswith("AgentAuditKit report: vulnerable-configs")


def test_one_h1_and_no_skipped_heading_level(examples_page: str) -> None:
    levels = [int(tag[1]) for tag, _, _ in _parse(examples_page).tags if re.fullmatch(r"h[1-6]", tag)]
    assert levels[0] == 1 and levels.count(1) == 1
    assert all(b - a <= 1 for a, b in zip(levels, levels[1:]))


def test_every_table_has_a_caption_and_scoped_headers(examples_page: str) -> None:
    tree = _parse(examples_page)
    tables = [i for i, (tag, _, _) in enumerate(tree.tags) if tag == "table"]
    assert len(tables) >= 3
    for i in tables:
        assert tree.tags[i + 1][0] == "caption", "a table's first child is its caption"
    ths = [attrs for tag, attrs, _ in tree.tags if tag == "th"]
    assert ths and all(attrs.get("scope") in ("col", "row") for attrs in ths)
    # Each body row of a findings table is headed by its rule.
    rows = [ctx for tag, _, ctx in tree.tags if tag == "tr" and "tbody" in ctx]
    assert rows


def test_each_wide_table_sits_in_a_focusable_named_scroll_region() -> None:
    """A severity table's region takes its name from the h3 above it, so a screen
    reader does not hear the caption as the region's name and again as the table's.
    The by-rule and suppressed regions take their caption's name instead: the
    heading there names the section or `<details>` around them, so it would repeat."""
    page = _render(_planted(), fail_on="high")
    tree = _parse(page)
    ids = {attrs["id"]: tag for tag, attrs, _ in tree.tags if "id" in attrs}
    regions = [attrs for tag, attrs, _ in tree.tags if attrs.get("class") == "table-wrap"]
    assert len(regions) == 4  # by rule, critical, high, suppressed
    for attrs in regions:
        assert attrs["role"] == "region" and attrs["tabindex"] == "0"
    named = {a["aria-labelledby"]: ids[a["aria-labelledby"]] for a in regions}
    assert named == {
        "by-rule-table-caption": "caption", "findings-critical": "h3", "findings-high": "h3",
        "suppressed-table-caption": "caption",
    }
    assert page.count("<caption id=") == 2
    # The visually hidden text in each row is absolutely positioned; without a
    # positioned scroll region it escapes the region's clipping and makes the whole
    # page scroll sideways on a phone (seen at 375 px in Chrome).
    assert re.search(r"\.table-wrap \{ position: relative; overflow-x: auto;", page)


def test_each_finding_has_details_named_for_its_rule_and_location() -> None:
    result = ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", "Server 'x' URL", 4)])
    page = _render(result, fail_on="high")
    assert (
        '<details class="screen-only"><summary>Show details<span class="visually-hidden"> for AAK-TRANSPORT-001 at '
        ".mcp.json:4</span></summary>"
    ) in page
    assert "<dt>Evidence</dt><dd><pre><code>Server &#x27;x&#x27; URL</code></pre></dd>" in page
    assert "Fails the build at --fail-on high" in page


def test_print_shows_every_finding_expanded_in_any_browser() -> None:
    """Each `<details>` has a print-only copy of its content: hidden on screen
    (so assistive technology meets it once), shown in print with the
    `<details>` hidden, which works in browsers without `::details-content`."""
    page = _render(_planted(), fail_on="high")
    css = page.split("<style>", 1)[1].split("</style>", 1)[0]
    screen, _, print_css = css.partition("@media print")
    assert ".print-only { display: none; }" in screen
    assert ".skip-link, nav, .screen-only { display: none; }" in print_css
    # An author rule beats the browser's own `[hidden] { display: none }`, so the
    # `hidden` copies below still print.
    assert ".print-only { display: block; }" in print_css
    pairs = re.findall(r'<details class="screen-only">(.*?)</details>\n<div class="print-only" hidden>(.*?)</div>',
                       page, re.S)
    assert len(pairs) == 3  # two findings and the suppressed list
    for inside, printed in pairs:
        content = inside.split("</summary>\n", 1)[1]
        # The suppressed table's print copy has no scroll region and no ids, so
        # the page keeps each id once.
        content = re.sub(r'<div class="table-wrap"[^>]*>\n|\n</div>\s*$| id="[^"]*"', "", content.strip())
        assert content == printed.strip()
    assert "<details>" not in page


def test_the_print_copies_are_hidden_with_page_styles_off() -> None:
    """With styles off (Firefox's No Style, reader views, text browsers, mail
    previews) only the `hidden` attribute keeps each finding from showing twice."""
    page = _render(_planted(), fail_on="high")
    tree = _parse(page)
    copies = [attrs for _, attrs, _ in tree.tags if "print-only" in attrs.get("class", "").split()]
    assert len(copies) == 3
    assert all("hidden" in attrs for attrs in copies)


def test_print_uses_the_light_palette_and_bordered_badges() -> None:
    css = _render(ScanResult()).split("<style>", 1)[1].split("</style>", 1)[0]
    print_css = css.split("@media print", 1)[1]
    light = " ".join(f"--{k}: {v};" for k, v in html_report.THEME["light"].items())
    assert f":root {{ color-scheme: light; {light} }}" in print_css
    assert css.index("@media print") > css.index("@media (prefers-color-scheme: dark)")
    assert ".sev { background: none; color: var(--text); border: 1px solid var(--text); }" in print_css


def test_severity_is_written_as_text(examples_page: str) -> None:
    body = examples_page.split("<body>", 1)[1]
    classes = re.findall(r'<span class="sev sev-([a-z]+)">([^<]*)</span>', body)
    assert classes
    assert all(text == sev.upper() for sev, text in classes)
    assert len(re.findall(r'class="sev ', body)) == len(classes), "every badge carries its severity as text"
    assert '<h3 id="findings-critical">Critical (' in examples_page


def test_an_incomplete_scan_says_so_in_the_title_a_section_and_the_summary() -> None:
    """A static page: a labelled section, not a live region."""
    page = _render(_planted(), EXAMPLES)
    tree = _parse(page)
    assert not [attrs for _, attrs, _ in tree.tags if attrs.get("role") in ("alert", "status")]
    assert "".join(tree.text_in["title"]) == "Incomplete scan: AgentAuditKit report: vulnerable-configs"
    assert ('<section id="incomplete" class="banner" aria-labelledby="incomplete-heading">\n'
            '<h2 id="incomplete-heading">This scan is incomplete</h2>') in page
    assert '<td>Incomplete (<a href="#incomplete">what did not finish</a>)</td>' in page
    assert "<p>1 part of the scan did not finish" in page
    clean = _render(ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 1)]), EXAMPLES)
    assert 'id="incomplete"' not in clean and "Incomplete scan" not in clean
    assert "".join(_parse(clean).text_in["title"]) == "AgentAuditKit report: vulnerable-configs"


def test_suppressed_findings_are_collapsed_and_counted() -> None:
    page = _render(_planted())
    assert '<h2 id="suppressed-heading">Suppressed (1)</h2>' in page
    assert '<details class="screen-only"><summary>Show the 1 suppressed finding</summary>' in page
    assert '<li><a href="#suppressed">Suppressed (1)</a></li>' in page


def test_the_advisory_hidden_count_is_in_the_summary_when_the_run_has_one() -> None:
    result = ScanResult()
    assert "advisory finding" not in _render(result)
    result.advisory_hidden = 4
    assert ("<li>4 advisory findings hidden and not counted above (posture checks that fire on nearly every "
            "config). Run the scan with <code>--include-advisory</code> to list them.</li>") in _render(result)
    result.advisory_hidden = 1
    assert "<li>1 advisory finding hidden and not counted above" in _render(result)


def _every_state() -> ScanResult:
    """One page with every count the report writes, at 1 and at 2."""
    result = _planted()
    result.findings += [make_finding("AAK-MCP-005", "a/.mcp.json", "npx x", 3),
                        make_finding("AAK-MCP-007", "a/.mcp.json", "low", 4)]
    result.data_feeds = {"maliciousReleases": {
        "generatedAt": "2026-11-01T00:00:00Z", "source": "osv", "origin": "cache", "entries": "1",
        "ageDays": "36", "stale": "true",
    }}
    result.advisory_hidden = 1
    return result


@pytest.mark.parametrize("floor", [Severity.LOW, Severity.MEDIUM, Severity.CRITICAL])
@pytest.mark.parametrize("fail_on", ["none", "critical", "medium"])
def test_no_page_writes_a_count_as_s_in_brackets(floor: Severity, fail_on: str) -> None:
    """"finding(s)" reads as "finding s" in a screen reader; counts are words.
    Text a rule's registry entry or a scanner wrote ("http(s)" in a description)
    is the rule's, not the report's, so it is taken out before the check."""
    for result in (_every_state(), _planted(), ScanResult(), run_scan(EXAMPLES)):
        page = html_report.format_results(result, floor, started=STARTED, fail_on=fail_on)
        for finding in result.findings + result.suppressed:
            for text in (finding.title, finding.description, finding.remediation, finding.evidence):
                page = page.replace(html_report._e(text), "") if text else page
        assert "(s)" not in page


def test_plural_helper() -> None:
    assert html_report._plural(1, "finding") == "1 finding"
    assert html_report._plural(0, "finding") == "0 findings"
    assert html_report._plural(2, "part") == "2 parts"


def test_a_command_in_a_notice_is_code_not_backticks() -> None:
    page = _render(_every_state())
    notes = page.split('<ul class="notes">', 1)[1].split("</ul>", 1)[0]
    assert "`" not in notes
    assert "<code>agent-audit-kit update</code>" in notes


def test_a_project_name_with_no_break_wraps_in_the_heading(tmp_path: Path) -> None:
    """A name with no break opportunity would scroll the page sideways at 320 px."""
    root = tmp_path / ("p" + "_" * 199)
    root.mkdir()
    page = _render(ScanResult(), root)
    assert f"<h1>Security scan of {root.name}</h1>" in page
    assert "h1 { font-size: 1.75rem; margin: 0.25rem 0; overflow-wrap: anywhere; }" in page


# --- Colour --------------------------------------------------------------------------------


def _luminance(colour: str) -> float:
    channels = [int(colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("scheme", sorted(html_report.THEME))
def test_every_text_pair_meets_4_5_to_1_and_every_ui_pair_3_to_1(scheme: str) -> None:
    palette = html_report.THEME[scheme]
    low_text = [(f, b, round(_contrast(palette[f], palette[b]), 2)) for f, b in html_report.CONTRAST_PAIRS
                if _contrast(palette[f], palette[b]) < 4.5]
    low_ui = [(f, b, round(_contrast(palette[f], palette[b]), 2)) for f, b in html_report.UI_PAIRS
              if _contrast(palette[f], palette[b]) < 3.0]
    assert low_text == [] and low_ui == []


def test_both_palettes_define_the_same_colours() -> None:
    assert set(html_report.THEME["light"]) == set(html_report.THEME["dark"])


def test_every_colour_the_stylesheet_pairs_is_a_checked_pair(examples_page: str) -> None:
    """Each CSS block's colours, against what they sit on, are pairs
    `CONTRAST_PAIRS` checks:

    - a block setting a text colour and a background: that pair;
    - a text colour only: on the page background (`bg`), which it inherits;
    - a background only: body text (`text`) and link colour (`link`) on it, as
      the text and any link inside inherit those (`a` sets `link` everywhere).
    """
    css = examples_page.split("<style>", 1)[1].split("</style>", 1)[0]
    used = set(re.findall(r"var\(--([a-z-]+)\)", css))
    assert used <= set(html_report.THEME["light"])
    checked = set(html_report.CONTRAST_PAIRS)
    background_only = []
    for block in re.findall(r"\{([^{}]*)\}", css):
        fg = re.search(r"(?<![-\w])color:\s*var\(--([a-z-]+)\)", block)
        bg = re.search(r"background:\s*var\(--([a-z-]+)\)", block)
        if fg and bg:
            assert (fg.group(1), bg.group(1)) in checked, block
        elif fg:
            assert (fg.group(1), "bg") in checked, block
        elif bg:
            background_only.append(bg.group(1))
            assert (("text", bg.group(1)) in checked and ("link", bg.group(1)) in checked), block
    assert sorted(background_only) == ["bg", "surface"]  # .skip-link and thead th: the check above ran


def test_dark_mode_print_and_forced_colours_are_in_the_stylesheet(examples_page: str) -> None:
    assert "@media (prefers-color-scheme: dark)" in examples_page
    assert "@media print" in examples_page
    assert "@media (forced-colors: active)" in examples_page


# --- Privacy and determinism -----------------------------------------------------------


def test_the_absolute_project_path_is_never_shown(tmp_path: Path) -> None:
    root = tmp_path / "my-agent-project"
    root.mkdir()
    (root / ".mcp.json").write_text('{"mcpServers": {"r": {"url": "http://mcp.example.com/sse"}}}', encoding="utf-8")
    page = _render(run_scan(root), root)
    assert str(tmp_path) not in page and str(root) not in page
    assert "Security scan of my-agent-project" in page


def test_a_machine_scan_names_no_directory() -> None:
    result = ScanResult(scope="machine")
    page = html_report.format_results(result, project_root=Path.home(), started=STARTED)
    assert "Security scan of this machine&#x27;s agent configs" in page
    assert str(Path.home()) not in page


def test_output_is_deterministic_apart_from_the_scan_time() -> None:
    result = run_scan(EXAMPLES)
    assert _render(result, EXAMPLES) == _render(result, EXAMPLES)
    later = html_report.format_results(result, project_root=EXAMPLES, started=datetime(2027, 1, 1, tzinfo=timezone.utc))
    strip = re.compile(r"<time[^>]*>.*?</time>")
    assert strip.sub("", later) == strip.sub("", _render(result, EXAMPLES))


def test_a_custom_rule_finding_links_its_own_page_or_none(tmp_path: Path) -> None:
    from _custom_findings import CUSTOM_PAGE, CUSTOM_TITLES, CUSTOM_WITH_PAGE, CUSTOM_WITHOUT_PAGE, custom_scan

    with custom_scan(tmp_path) as (root, result):
        page = _render(result, root, fail_on="high")
    _parse(page)
    with_page = (f'<th scope="row"><a href="{CUSTOM_PAGE}">{CUSTOM_WITH_PAGE}</a></th>'
                 f"<td>{CUSTOM_TITLES[CUSTOM_WITH_PAGE]}</td>")
    without = f'<th scope="row">{CUSTOM_WITHOUT_PAGE}</th><td>{CUSTOM_TITLES[CUSTOM_WITHOUT_PAGE]}</td>'
    assert page.count(with_page) == 2 and page.count(without) == 2  # the by-rule table and its severity table
    assert "/docs/rules/CUSTOM-" not in page
