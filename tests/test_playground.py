"""The browser playground: `run_snippet`, the page that calls it, and the docs build that ships it.

`docs/playground/` runs AgentAuditKit in the reader's browser, in Pyodide, on one pasted
file. These tests hold, under CPython:

- `agent_audit_kit.playground.run_snippet` returns the json-v1 report for each file name the
  page offers, reports the page's example for each one, reads only the bundled feeds, opens
  no connection, refuses a scanner it cannot import, and puts the environment back;
- the page pins one Pyodide release with integrity hashes, and its pins agree with the trust
  page's table (`scripts/network_surfaces.py`) and with `playground.js`;
- the page meets the WCAG 2.2 AA structure it was built to (labels, a skip link, a polite
  status region, a captioned table with column headers, `lang`, reduced motion) and its colour
  tokens clear 4.5:1 for text and 3:1 for borders and the focus ring, in both schemes;
- `scripts/mkdocs_hooks.py` publishes the wheel with the hash the page checks, and refuses one
  of another version.

`scripts/playground_check.mjs` runs the same wheel in Node's `pyodide` package
(.github/workflows/playground.yml), which these tests cannot do offline.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from _os_legs import set_home

from agent_audit_kit import engine, vuln_db
from agent_audit_kit.output.json_report import REPORT_SCHEMA_VERSION
from agent_audit_kit.playground import MAX_SNIPPET_BYTES, PLAYGROUND_FILENAMES, parse_problem, run_snippet

REPO = Path(__file__).resolve().parent.parent
PAGE_DIR = REPO / "docs" / "playground"
sys.path.insert(0, str(REPO / "scripts"))

import nav_liveness  # noqa: E402
import network_surfaces  # noqa: E402

EXAMPLES: dict[str, str] = json.loads((PAGE_DIR / "examples.json").read_text(encoding="utf-8"))
HTML = (PAGE_DIR / "index.html").read_text(encoding="utf-8")
SCRIPT = (PAGE_DIR / "playground.js").read_text(encoding="utf-8")
CSS = (PAGE_DIR / "playground.css").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# run_snippet
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", PLAYGROUND_FILENAMES)
def test_each_offered_file_reports_its_example(filename: str) -> None:
    report = run_snippet(filename, EXAMPLES[filename])
    assert report["schemaVersion"] == REPORT_SCHEMA_VERSION
    assert report["findings"], f"the page's example for {filename} reports nothing"
    assert report["summary"]["complete"] is True
    assert report["summary"]["agentSurfaceFiles"] >= 1, f"{filename} was not read as an agent file"
    # One skill rule writes the bundle's path with a leading "./"; every finding is about the one file.
    assert {_without_dot_slash(f["filePath"]) for f in report["findings"]} == {filename}


def _without_dot_slash(file_path: str) -> str:
    return file_path[2:] if file_path.startswith("./") else file_path


def test_the_report_is_json_v1_by_the_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((REPO / "schema" / "scan-report-v1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(run_snippet(".mcp.json", EXAMPLES[".mcp.json"]))


def test_a_clean_file_reports_nothing_and_says_it_read_one_agent_file() -> None:
    report = run_snippet(".mcp.json", '{"mcpServers": {}}\n')
    assert report["findings"] == []
    assert report["summary"]["filesScanned"] == 1


@pytest.mark.parametrize("filename", ["../.mcp.json", "/etc/passwd", "notes.txt", ".MCP.JSON", ""])
def test_only_the_offered_file_names_are_taken(filename: str) -> None:
    with pytest.raises(ValueError, match="the playground scans one of"):
        run_snippet(filename, "{}")


def test_text_over_the_config_cap_is_refused() -> None:
    with pytest.raises(ValueError, match="at most"):
        run_snippet(".mcp.json", "é" * (MAX_SNIPPET_BYTES // 2 + 1))


@pytest.mark.parametrize("filename", [n for n in PLAYGROUND_FILENAMES if n.endswith(".json")])
def test_a_json_file_that_does_not_parse_is_reported_where_it_stops(filename: str) -> None:
    """Every reader skips unparseable JSON with no finding and no notice; the page must say so."""
    assert parse_problem(filename, EXAMPLES[filename]) is None
    broken = EXAMPLES[filename].rstrip().rstrip("}")
    problem = parse_problem(filename, broken)
    assert problem and problem["message"].startswith("not valid JSON") and problem["line"] >= 1


def test_comments_count_as_json_where_the_scanners_accept_them() -> None:
    jsonc = '{\n  // a comment\n  "mcpServers": {},\n}\n'
    assert parse_problem(".mcp.json", jsonc) is None
    assert parse_problem(".vscode/mcp.json", jsonc.replace("mcpServers", "servers")) is None
    assert parse_problem(".claude/settings.json", '{\n  // a comment\n  "a": 1\n}\n') is not None
    assert parse_problem("SKILL.md", "{ not json") is None
    assert parse_problem(".cursor/hooks.json", "[" * 100_000) == {
        "line": 1, "column": 1, "message": "nested too deep to parse",
    }


def test_an_aak_ignore_comment_gets_the_clis_notice() -> None:
    """None of the offered files has a comment syntax aak-ignore is read in, and the CLI says so."""
    text = EXAMPLES[".vscode/mcp.json"].replace(
        '"url": "http://tickets.example.com/sse"',
        '"url": "http://tickets.example.com/sse" // aak-ignore: AAK-TRANSPORT-003 legacy server',
    )
    report = run_snippet(".vscode/mcp.json", text)
    assert "AAK-TRANSPORT-003" in {f["ruleId"] for f in report["findings"]}
    assert [n["kind"] for n in report.get("notices", [])] == ["inline-invalid"]


def _plant_feed_caches(state: Path) -> None:
    """A parseable copy of every feed in `state`, as `aak update` writes them."""
    state.mkdir(parents=True)
    data = REPO / "agent_audit_kit" / "data"
    for name in ("malicious_releases.json", "advisories.json", "runtime_advisories.json", "vuln_db.json"):
        (state / name).write_text((data / name).read_text(encoding="utf-8"), encoding="utf-8")


@pytest.mark.parametrize("aak_home", [False, True], ids=["home", "AAK_HOME"])
def test_only_the_bundled_feeds_are_read_and_the_home_is_put_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aak_home: bool
) -> None:
    home = tmp_path / "home"
    state = tmp_path / "aak-home" if aak_home else home / ".agent-audit-kit"
    _plant_feed_caches(state)
    set_home(monkeypatch, home)
    if aak_home:
        monkeypatch.setenv("AAK_HOME", str(state))
    assert vuln_db.cached_db_path() == state / "vuln_db.json"
    reads: list[Path] = []
    real_load = vuln_db.load_database

    def watched() -> dict:
        reads.append(vuln_db.cached_db_path())
        return real_load()

    monkeypatch.setattr(vuln_db, "load_database", watched)

    report = run_snippet(".mcp.json", EXAMPLES[".mcp.json"])

    origins = {name: feed.get("origin") for name, feed in report["dataFeeds"].items()}
    assert set(origins.values()) == {"bundled"}, origins
    assert all(state not in path.parents for path in reads), reads
    assert os.environ["HOME"] == os.environ["USERPROFILE"] == str(home)
    assert os.environ.get("AAK_HOME") == (str(state) if aak_home else None)
    assert vuln_db.cached_db_path() == state / "vuln_db.json"


def test_no_connection_is_opened_and_the_fetch_variable_comes_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_FETCH_SERVER_CARD_URL", "https://card.example.com")
    calls: list[str] = []

    def refuse(*args: object, **kwargs: object) -> Any:
        calls.append(repr(args[:2]))
        raise OSError("network use trapped")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

    report = run_snippet(".mcp.json", '{"mcpServers": {"r": {"type": "http", "url": "http://mcp.example.invalid/mcp"}}}')

    assert calls == []
    assert "AAK-TRANSPORT-001" in {f["ruleId"] for f in report["findings"]}
    assert os.environ["AAK_FETCH_SERVER_CARD_URL"] == "https://card.example.com"


def test_a_scanner_that_cannot_import_fails_the_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """The browser has no CI: a scanner missing there must say so, not drop its rules in silence."""
    monkeypatch.setattr(
        engine, "_OPTIONAL_SCANNERS", (*engine._OPTIONAL_SCANNERS, ("no_such_scanner_module", "Missing", []))
    )
    engine.reset_registry()
    try:
        with pytest.raises(engine.ScannerLoadError):
            run_snippet(".mcp.json", "{}")
    finally:
        monkeypatch.undo()
        engine.reset_registry()


# ---------------------------------------------------------------------------
# The page's pins
# ---------------------------------------------------------------------------

_LOADER_RE = re.compile(
    r'<script src="https://cdn\.jsdelivr\.net/pyodide/v(?P<version>[^/"]+)/full/pyodide\.js"\s+'
    r'integrity="(?P<integrity>[^"]+)"\s+crossorigin="anonymous"'
)
_SRI_RE = re.compile(r"sha(256|384|512)-[A-Za-z0-9+/]+={0,2}")


def _script_const(name: str) -> str:
    match = re.search(rf'const {name} = "([^"]+)";', SCRIPT)
    assert match, f"playground.js has no {name}"
    return match.group(1)


def test_the_page_pins_one_exact_pyodide_release_with_integrity() -> None:
    loaders = list(_LOADER_RE.finditer(HTML))
    assert len(loaders) == 1, "index.html must load pyodide.js once, by a pinned versioned URL with integrity"
    version = loaders[0]["version"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"{version} is not an exact release"
    assert _SRI_RE.fullmatch(loaders[0]["integrity"])
    assert _script_const("PYODIDE_VERSION") == version == network_surfaces.PLAYGROUND_PYODIDE_VERSION
    assert _SRI_RE.fullmatch(_script_const("LOCK_INTEGRITY"))


def test_every_script_is_the_pinned_loader_or_the_pages_own() -> None:
    sources = re.findall(r"<script\b([^>]*)>", HTML, re.IGNORECASE)
    assert all("src=" in attrs for attrs in sources), "no inline script: the page's policy forbids one"
    srcs = sorted(re.search(r'src="([^"]+)"', attrs).group(1) for attrs in sources)  # type: ignore[union-attr]
    assert srcs == sorted([
        f"https://cdn.jsdelivr.net/pyodide/v{network_surfaces.PLAYGROUND_PYODIDE_VERSION}/full/pyodide.js",
        "playground.js",
    ])


def test_the_policy_lets_the_browser_connect_only_to_the_site_and_jsdelivr() -> None:
    match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', HTML)
    assert match, "index.html has no Content-Security-Policy"
    policy = {d.split()[0]: d.split()[1:] for d in (p.strip() for p in match.group(1).split(";")) if d}
    assert policy["default-src"] == ["'none'"]
    assert policy["connect-src"] == ["'self'", "https://cdn.jsdelivr.net"]
    assert policy["script-src"] == ["'self'", "https://cdn.jsdelivr.net", "'wasm-unsafe-eval'"]
    assert policy["form-action"] == ["'none'"]


def test_the_trust_page_names_the_pinned_release_and_every_host() -> None:
    page = (REPO / "docs" / "trust" / "data-handling.md").read_text(encoding="utf-8")
    assert network_surfaces.render_playground_table() in page
    version = network_surfaces.PLAYGROUND_PYODIDE_VERSION
    assert any(f"pyodide/v{version}/full/" in row.source for row in network_surfaces.PLAYGROUND_DOWNLOADS)
    hosts = set(re.findall(r"https://([a-z0-9.-]+)/", SCRIPT + HTML)) - {"pyodide.org", "github.com"}
    assert hosts == {"cdn.jsdelivr.net"}, f"the page reaches hosts the trust page does not name: {hosts}"


def test_the_picker_and_the_examples_offer_exactly_the_file_names_run_snippet_takes() -> None:
    options = re.findall(r'<option value="([^"]+)"', HTML)
    assert tuple(options) == PLAYGROUND_FILENAMES
    assert tuple(EXAMPLES) == PLAYGROUND_FILENAMES


def test_nav_liveness_probes_every_playground_file() -> None:
    for site_path in nav_liveness.PLAYGROUND_PATHS:
        name = site_path.split("/", 1)[1] or "index.html"
        assert name == "wheel.json" or (PAGE_DIR / name).is_file(), site_path
    served = {p.rsplit("/", 1)[1] for p in nav_liveness.PLAYGROUND_PATHS}
    on_disk = {p.name for p in PAGE_DIR.iterdir()} - {"index.html"}
    assert on_disk <= served, f"files in docs/playground/ no liveness check requests: {on_disk - served}"


# ---------------------------------------------------------------------------
# Accessibility (WCAG 2.2 AA)
# ---------------------------------------------------------------------------


class _Elements(HTMLParser):
    """Every start tag with its attributes, in document order."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}))


def _tags() -> list[tuple[str, dict[str, str]]]:
    parser = _Elements()
    parser.feed(HTML)
    return parser.tags


def test_the_page_declares_its_language_and_has_a_title() -> None:
    assert re.search(r'<html lang="en">', HTML)
    assert re.search(r"<title>[^<]+</title>", HTML)


def test_a_skip_link_comes_first_and_lands_on_main() -> None:
    tags = _tags()
    focusable = [(t, a) for t, a in tags if t in {"a", "button", "select", "textarea", "input"}]
    first_tag, first = focusable[0]
    assert first_tag == "a" and first.get("href") == "#main" and "skip-link" in first.get("class", "")
    assert any(t == "main" and a.get("id") == "main" for t, a in tags)


def test_every_control_has_a_label_and_a_described_hint() -> None:
    tags = _tags()
    labelled = {a["for"] for t, a in tags if t == "label" and "for" in a}
    ids = {a["id"] for _t, a in tags if "id" in a}
    for tag, attrs in tags:
        if tag in {"select", "textarea", "input"}:
            assert attrs.get("id") in labelled, f"<{tag}> has no <label for>"
            for ref in attrs.get("aria-describedby", "").split():
                assert ref in ids, f"<{tag}> is described by #{ref}, which does not exist"


def test_the_paste_box_says_it_is_required() -> None:
    textarea = [a for t, a in _tags() if t == "textarea"][0]
    assert "required" in textarea
    assert re.search(r'<p id="snippet-hint" class="hint">Required\.', HTML)
    assert re.search(r'<form id="scan-form"[^>]*\bnovalidate\b', HTML), "the page writes its own error message"


def test_buttons_say_what_they_do_and_never_submit_twice() -> None:
    tags = _tags()
    buttons = [a for t, a in tags if t == "button"]
    assert [b.get("type") for b in buttons] == ["submit", "button"]
    for label in ("Scan", "Paste an example for this file name"):
        assert f">{label}</button>" in HTML
    assert "aria-disabled" in SCRIPT and ".disabled" not in SCRIPT, "a disabled button drops keyboard focus"
    assert re.search(r'button\[aria-disabled="true"\] \{[^}]*border-style: dashed;', CSS), "busy without colour"
    # A press held while Python blocks the page is ignored, not a second scan.
    assert re.search(r"await pause\(\d+\);\s*setBusy\(false\);", SCRIPT)


def _announcements() -> list[str]:
    """The text of every announce() and enterStep() call in playground.js."""
    return re.findall(r"(?:announce|enterStep)\(\s*([^;]*?)\);", SCRIPT, re.S)


def test_status_messages_go_to_one_polite_live_region() -> None:
    status = [a for t, a in _tags() if a.get("id") == "status"]
    assert status and status[0].get("role") == "status" and status[0].get("aria-live") == "polite"
    for message in (
        "Downloading Python, about 9 MB.", "Loading AgentAuditKit.", "Still loading, ", "Scanning ",
        "Scan finished. ", "The scan could not run. ", "Earlier results were cleared.", "under Results.",
        "Replaced File contents with the example for ", "There is no example for ",
    ):
        assert message in SCRIPT, f"{message!r} is not announced"
    assert not any("VERSION" in call or "meta.version" in call for call in _announcements()), (
        "a version number is read out digit by digit"
    )
    assert "innerHTML" not in SCRIPT, "findings carry pasted text: build nodes with textContent"
    assert "aria-busy" not in SCRIPT, "the results are hidden while busy"


def test_a_repeated_message_is_spoken_again() -> None:
    body = SCRIPT[SCRIPT.index("function announce(message)"): SCRIPT.index("function silence()")]
    assert 'statusLine.textContent = "";' in body and "window.setTimeout(" in body and "clearTimeout" in body


def test_the_scanning_message_lands_before_python_blocks_the_page() -> None:
    delay = int(re.search(r"ANNOUNCE_DELAY_MS = (\d+);", SCRIPT).group(1))  # type: ignore[union-attr]
    settle = SCRIPT[SCRIPT.index("function settle()"): SCRIPT.index("function lastLine(")]
    assert settle.count("requestAnimationFrame") == 2
    waits = [int(ms) for ms in re.findall(r"setTimeout\(finish, (\d+)\)", settle)]
    assert waits and min(waits) > delay
    assert re.search(r'enterStep\("Scanning " \+ name \+ "\."\);\s*await settle\(\);', SCRIPT)


def _harness(scenario: str) -> dict[str, Any]:
    """Run playground.js in Node against a fake page and Pyodide (tests/fixtures/playground/harness.mjs)."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    out = subprocess.run(
        [node, str(REPO / "tests" / "fixtures" / "playground" / "harness.mjs"), str(PAGE_DIR / "playground.js"), scenario],
        capture_output=True, text=True, timeout=60, check=True,
    )
    result: dict[str, Any] = json.loads(out.stdout.strip().splitlines()[-1])
    return result


def test_a_press_queued_during_the_freeze_does_not_overwrite_the_result() -> None:
    """Presses made while Python holds the page are handled after the scan, while it is still busy.

    Re-announcing the step then cancelled "Scan finished ..." and left "Scanning X." on an idle
    page; a press just before the freeze emptied the region for the whole of it. Against the
    script before the fix, this harness ends on "Scanning .mcp.json." with a blank freeze.
    """
    result = _harness("queued-press")
    assert result["scans"] == 1, "a queued press started a second scan"
    assert result["duringFreeze"] == "Scanning .mcp.json.", result
    assert result["final"].startswith("Scan finished. 1 finding in .mcp.json"), result
    assert "See " not in result["final"], "the feed-date note is not one that changes the reading"


def test_unparseable_text_is_announced_once_with_where_it_stops() -> None:
    final = _harness("broken-json")["final"]
    assert final == (
        "Scan finished. No findings in .mcp.json, but the text is not valid JSON at line 1, column 2, "
        "so this is not a clean result. See 1 note under Results."
    )


def test_only_notes_that_change_the_reading_are_counted_aloud() -> None:
    for text in ('"Feeds: the copies bundled', "counted but not listed", "suppressed by aak-ignore"):
        call = SCRIPT[SCRIPT.index(text): SCRIPT.index(");", SCRIPT.index(text))]
        assert call.rstrip().endswith("false"), f"the note {text!r} must not be counted aloud"
    assert '" See " + plural(tellingNotes, "note", "notes") + " under Results."' in SCRIPT
    assert 'plural(notices, "notice", "notices")' not in SCRIPT, "the notes count already covers notices"


def test_a_validation_error_is_not_also_put_in_the_status_region() -> None:
    for kind in ("empty", "size"):
        start = SCRIPT.index(f'showError(\n        "{kind}"' if kind == "size" else f'showError("{kind}"')
        branch = SCRIPT[start: SCRIPT.index("return;", start)]
        assert "silence();" in branch and "announce(" not in branch and "snippet.focus();" in branch
    assert "aak scan on your own machine" in SCRIPT
    assert 'errorKind === "size" && byteLength(snippet.value) <= MAX_SNIPPET_BYTES' in SCRIPT


def test_a_failure_speaks_one_sentence_and_shows_its_detail_outside_the_region() -> None:
    detail = [a for t, a in _tags() if a.get("id") == "failure-detail"][0]
    assert "role" not in detail and "aria-live" not in detail
    assert HTML.index('id="failure-detail"') > HTML.index('id="status"')
    assert "Could not download " in SCRIPT and "showFailure(failure.detail);" in SCRIPT


def test_the_results_table_has_a_caption_and_column_headers() -> None:
    table = HTML[HTML.index("<table"): HTML.index("</table>")]
    assert "<caption" in table
    headers = re.findall(r'<th scope="col">([^<]+)</th>', table)
    assert headers == ["Severity", "Rule", "Line", "Finding", "How to fix it"]
    wrap = [a for t, a in _tags() if a.get("id") == "table-wrap"][0]
    assert wrap.get("role") == "region" and wrap.get("aria-labelledby")
    # Focusable only while it scrolls sideways, and never taken away while it has focus.
    assert "tabindex" not in wrap
    assert "tableWrap.scrollWidth > tableWrap.clientWidth" in SCRIPT
    assert "document.activeElement !== tableWrap" in SCRIPT
    # Text-only zoom and a narrower column change the overflow without a window resize.
    assert "new window.ResizeObserver(updateTableFocus)" in SCRIPT
    assert "watcher.observe(tableWrap);" in SCRIPT and 'watcher.observe(document.getElementById("findings"));' in SCRIPT


def test_each_finding_row_is_named_by_its_rule() -> None:
    assert 'document.createElement("th");' in SCRIPT and 'rule.scope = "row";' in SCRIPT
    assert re.search(r"tbody th \{\s*font-weight: normal;", CSS)
    assert 'label.textContent = "Evidence: ";' in SCRIPT and 'label.className = "visually-hidden";' in SCRIPT
    assert 'finding.remediation || "none given"' in SCRIPT


def test_long_text_wraps_instead_of_widening_the_page() -> None:
    assert re.search(r"\.status \{[^}]*min-width: 0;[^}]*overflow-wrap: anywhere;", CSS)
    assert re.search(r"#summary,\s*\.notes li \{\s*overflow-wrap: anywhere;", CSS)
    assert re.search(r"\.table-wrap \{[^}]*container-type: inline-size;[^}]*scroll-padding-inline: 1rem;", CSS)
    assert "max-width: calc(100cqi - 1.5rem);" in CSS


def test_severity_is_written_in_words_not_only_in_colour() -> None:
    assert "badge.textContent = severityLabel(finding.severity)" in SCRIPT
    for severity in ("critical", "high", "medium", "low", "info"):
        assert f".sev-{severity} {{" in CSS


def test_the_spinner_stops_for_reduced_motion_and_is_hidden_from_screen_readers() -> None:
    assert re.search(r"@media \(prefers-reduced-motion: reduce\)\s*\{\s*\.spinner\s*\{\s*animation: none;", CSS)
    spinner = [a for t, a in _tags() if a.get("id") == "spinner"][0]
    assert spinner.get("aria-hidden") == "true"
    forced = CSS[CSS.index("@media (forced-colors: active)"):]
    assert re.search(r"\.spinner \{\s*border-color: GrayText;\s*border-top-color: CanvasText;", forced)


def test_every_focusable_element_gets_a_visible_focus_ring() -> None:
    assert re.search(r":focus-visible\s*\{\s*outline: 3px solid var\(--focus\);", CSS)
    assert "outline: none" not in CSS.replace("main:focus {\n  outline: none;", "")


def _tokens(block: str) -> dict[str, str]:
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6});", block))


def _schemes() -> dict[str, dict[str, str]]:
    light = _tokens(CSS[CSS.index(":root {"): CSS.index("}", CSS.index(":root {"))])
    dark_at = CSS.index("@media (prefers-color-scheme: dark)")
    dark = dict(light, **_tokens(CSS[dark_at: CSS.index("}", CSS.index(":root {", dark_at))]))
    return {"light": light, "dark": dark}


def _luminance(colour: str) -> float:
    def channel(value: int) -> float:
        c = value / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (int(colour[i: i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def _contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


#: Text and the background it sits on (1.4.3, 4.5:1).
_TEXT_PAIRS = [
    ("fg", "bg"), ("muted", "bg"), ("link", "bg"), ("error", "bg"), ("fg", "surface"),
    ("fg", "note-bg"), ("link", "note-bg"), ("button-fg", "button-bg"), ("secondary-fg", "secondary-bg"),
    *[(f"sev-{s}-fg", f"sev-{s}-bg") for s in ("critical", "high", "medium", "low", "info")],
]
#: A control's edge or the focus ring and what is around it (1.4.11, 3:1). The ring is measured
#: against the page, not the red button it surrounds, which holds only while it stands off the
#: control (the offset pinned below). `button-bg` on `bg` is a busy button's dashed edge.
_EDGE_PAIRS = [("border", "bg"), ("focus", "bg"), ("focus", "note-bg"), ("error", "bg"), ("button-bg", "bg")]


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_colours_clear_wcag_aa_contrast(scheme: str) -> None:
    ring = re.search(r":focus-visible\s*\{[^}]*outline-offset: (\d+)px;", CSS)
    assert ring and int(ring.group(1)) >= 2, "the focus ring must stand off the control to sit on the page"
    tokens = _schemes()[scheme]
    low = [
        f"{fg} on {bg}: {_contrast(tokens[fg], tokens[bg]):.2f}:1 (needs {need}:1)"
        for pairs, need in ((_TEXT_PAIRS, 4.5), (_EDGE_PAIRS, 3.0))
        for fg, bg in pairs
        if _contrast(tokens[fg], tokens[bg]) < need
    ]
    assert not low, f"{scheme} scheme: {low}"


def test_the_contrast_check_is_not_vacuous() -> None:
    tokens = _schemes()
    assert tokens["light"]["bg"] != tokens["dark"]["bg"]
    assert _contrast("#777777", "#ffffff") < 4.5 < _contrast("#595959", "#ffffff")


# ---------------------------------------------------------------------------
# The docs build ships the wheel
# ---------------------------------------------------------------------------


def _hooks() -> Any:
    pytest.importorskip("mkdocs.structure.files", reason="mkdocs is not installed")
    spec = importlib.util.spec_from_file_location("mkdocs_hooks_playground", REPO / "scripts" / "mkdocs_hooks.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["mkdocs_hooks_playground"] = module  # its dataclasses resolve their own module
    spec.loader.exec_module(module)
    return module


def _config(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        site_dir=str(tmp_path / "site"), use_directory_urls=True, plugins=SimpleNamespace(_current_plugin=None)
    )


def _wheel(tmp_path: Path, version: str) -> Path:
    wheel = tmp_path / f"agent_audit_kit-{version}-py3-none-any.whl"
    wheel.write_bytes(b"not really a wheel")
    return wheel


def test_the_build_publishes_the_wheel_with_the_hash_the_page_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hooks = _hooks()
    version = hooks.checkout_version()
    wheel = _wheel(tmp_path, version)
    monkeypatch.setenv(hooks.PLAYGROUND_WHEEL_ENV, str(wheel))
    files: list[Any] = []
    hooks._publish_playground(files, _config(tmp_path))
    by_uri = {f.src_uri: f for f in files}
    assert set(by_uri) == {f"playground/{wheel.name}", "playground/wheel.json"}
    manifest = json.loads(by_uri["playground/wheel.json"].content_string)
    digest = base64.b64encode(hashlib.sha256(wheel.read_bytes()).digest()).decode("ascii")
    assert manifest == {"wheel": wheel.name, "version": version, "integrity": f"sha256-{digest}"}
    assert by_uri[f"playground/{wheel.name}"].abs_src_path == str(wheel.resolve())


def test_a_build_without_a_wheel_says_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hooks = _hooks()
    monkeypatch.delenv(hooks.PLAYGROUND_WHEEL_ENV, raising=False)
    files: list[Any] = []
    hooks._publish_playground(files, _config(tmp_path))
    manifest = json.loads(files[0].content_string)
    assert manifest["wheel"] is None and "did not publish" in manifest["reason"]


def test_a_wheel_of_another_version_fails_the_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hooks = _hooks()
    monkeypatch.setenv(hooks.PLAYGROUND_WHEEL_ENV, str(_wheel(tmp_path, "0.0.1")))
    with pytest.raises(ValueError, match="Build the wheel from this checkout"):
        hooks._publish_playground([], _config(tmp_path))
    monkeypatch.setenv(hooks.PLAYGROUND_WHEEL_ENV, str(tmp_path / "missing.whl"))
    with pytest.raises(FileNotFoundError):
        hooks._publish_playground([], _config(tmp_path))


def test_the_checkout_version_is_the_package_version() -> None:
    from agent_audit_kit import __version__

    assert _hooks().checkout_version() == __version__
