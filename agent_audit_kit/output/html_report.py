"""The HTML report (`aak scan --format html`): one self-contained file to read or share.

For a reviewer without a code-scanning platform. The file holds everything it
shows: no `<script>`, no stylesheet, font or image from anywhere, only inline
CSS. A Content-Security-Policy `<meta>` forbids every fetch and every script, so
even an escaping bug could not run code, and every text from the scan goes
through `html.escape`, because evidence is text from the scanned repository.
Links to rule pages are plain `<a href="https://...">`, which load nothing until
followed. The header names the scanned directory by its last part only, never
its absolute path.

Accessibility (WCAG 2.2 AA): `lang`, a skip link to `<main>`, header, nav, main
and footer landmarks, one `h1` and nested headings, real data tables with a
`<caption>`, `<th scope="col">` headers and the rule id as `<th scope="row">`,
severity always written as text beside any colour, an incomplete scan named in
the `<title>` and in a labelled section at the top of `<main>` (a static page, so
no live region), `<details>` for each finding's evidence and fix (keyboard
operable by default), a visible focus ring, each wide table in a focusable scroll
region (named by its heading, or by its caption where the heading would repeat the
name of the section around it), and counts written as words ("1 finding", never
"finding(s)"). Colours come from `THEME`, one palette per colour scheme, switched
by `prefers-color-scheme`; `CONTRAST_PAIRS` lists every text-on-background pair
the CSS uses, and tests/test_output_html.py holds each to 4.5:1 (3:1 for the
focus ring and borders, `UI_PAIRS`) in both palettes. Windows high-contrast mode
keeps the badges' borders.

Printing (or saving as PDF) always uses the light palette, draws the badges as
bordered text because a printer drops backgrounds, and prints every finding
expanded in any browser: each `<details>` has a print-only copy of its content
beside it, marked `hidden` (so assistive technology, and a reader with page styles
off, meets the content once), and print's stylesheet shows the copies and hides
the `<details>`. `::details-content` would open
`<details>` only in browsers from 2025 on.

Apart from the scan time the output is deterministic, and no row is capped.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path, PurePath

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_warnings
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output._common import (
    SEVERITIES,
    advisory_hidden,
    fails_gate,
    help_uri,
    is_incomplete_record,
    location,
    original_severity,
    reported,
    rule_title,
    suppressed_shown,
    suppression_reason,
)
from agent_audit_kit.output.notices import analysis_notes, no_agent_surface_notice, suppressed_summary
from agent_audit_kit.rules.links import DOCS_URL

__all__ = [
    "BY_CAPTION", "CONTRAST_PAIRS", "CSP", "THEME", "UI_PAIRS", "format_results", "page_head", "table_region",
    "time_element",
]

#: The page's Content-Security-Policy: nothing may load and nothing may run.
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

#: The colours, one palette per colour scheme; each becomes a `--name` property.
THEME: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#ffffff", "surface": "#f6f8fa", "text": "#1f2328", "muted": "#545d68", "link": "#0550ae",
        "border": "#6e7781", "focus": "#0550ae", "code-bg": "#eff2f5",
        "alert-bg": "#fff0ee", "alert-text": "#82071e", "alert-border": "#cf222e",
        "critical-bg": "#8c0a1c", "critical-fg": "#ffffff", "high-bg": "#953800", "high-fg": "#ffffff",
        "medium-bg": "#6c4a00", "medium-fg": "#ffffff", "low-bg": "#0550ae", "low-fg": "#ffffff",
        "info-bg": "#545d68", "info-fg": "#ffffff",
    },
    "dark": {
        "bg": "#0d1117", "surface": "#161b22", "text": "#e6edf3", "muted": "#9ea7b3", "link": "#58a6ff",
        "border": "#7d8590", "focus": "#58a6ff", "code-bg": "#1c2129",
        "alert-bg": "#2d1215", "alert-text": "#ffc1bc", "alert-border": "#f85149",
        "critical-bg": "#ffaba8", "critical-fg": "#0d1117", "high-bg": "#ffb77c", "high-fg": "#0d1117",
        "medium-bg": "#e3b341", "medium-fg": "#0d1117", "low-bg": "#a5d6ff", "low-fg": "#0d1117",
        "info-bg": "#c9d1d9", "info-fg": "#0d1117",
    },
}

#: Every (text, background) pair the stylesheet puts together: 4.5:1 or more.
CONTRAST_PAIRS: tuple[tuple[str, str], ...] = (
    ("text", "bg"), ("text", "surface"), ("text", "code-bg"), ("text", "alert-bg"),
    ("muted", "bg"), ("muted", "surface"), ("link", "bg"), ("link", "surface"), ("alert-text", "alert-bg"),
    *((f"{s.value}-fg", f"{s.value}-bg") for s in SEVERITIES),
)

#: The focus ring and borders against what they sit on: 3:1 or more.
UI_PAIRS: tuple[tuple[str, str], ...] = (
    ("focus", "bg"), ("focus", "surface"), ("border", "bg"), ("border", "surface"),
    ("alert-border", "alert-bg"), ("alert-border", "bg"),
)

_TITLES = {s: s.value.capitalize() for s in SEVERITIES}


def _e(value: object) -> str:
    """Escaped text, quotes included, so it is safe in content and attributes."""
    return html.escape(str(value), quote=True)


def _plural(count: int, singular: str, plural: str = "") -> str:
    """`1 finding`, `2 findings`: a count with its noun, never `finding(s)`, which a
    screen reader reads as "finding s"."""
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


_BACKTICKS = re.compile(r"`([^`]+)`")


def _with_code(text: str) -> str:
    """`text` escaped, with each backtick span (a command in a notice) as `<code>`."""
    return _BACKTICKS.sub(r"<code>\1</code>", _e(text))


def _vars(palette: dict[str, str]) -> str:
    return " ".join(f"--{name}: {value};" for name, value in palette.items())


def _stylesheet() -> str:
    sev = "\n".join(
        f".sev-{s.value} {{ background: var(--{s.value}-bg); color: var(--{s.value}-fg); }}" for s in SEVERITIES
    )
    return f"""
:root {{ color-scheme: light dark; {_vars(THEME["light"])} }}
@media (prefers-color-scheme: dark) {{ :root {{ {_vars(THEME["dark"])} }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); font: 1rem/1.5 system-ui, -apple-system,
  "Segoe UI", Roboto, sans-serif; }}
a {{ color: var(--link); text-decoration: underline; }}
:focus-visible {{ outline: 3px solid var(--focus); outline-offset: 2px; }}
#main:focus {{ outline: none; }}
.skip-link {{ position: absolute; left: 1rem; top: -10rem; padding: 0.5rem 1rem; background: var(--bg);
  border: 2px solid var(--focus); z-index: 10; }}
.skip-link:focus {{ top: 1rem; }}
header, nav, main, footer {{ max-width: 72rem; margin: 0 auto; padding: 0 1rem; }}
header {{ padding-top: 1.5rem; }}
.tool, .meta, footer {{ color: var(--muted); }}
h1 {{ font-size: 1.75rem; margin: 0.25rem 0; overflow-wrap: anywhere; }}
h2 {{ font-size: 1.4rem; margin: 2rem 0 0.75rem; }}
h3 {{ font-size: 1.15rem; margin: 1.5rem 0 0.5rem; }}
nav ul {{ list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 0.5rem 1.25rem; }}
.banner {{ margin: 1.5rem 0; padding: 1rem 1.25rem; background: var(--alert-bg); color: var(--alert-text);
  border: 2px solid var(--alert-border); border-left-width: 0.5rem; }}
.banner h2 {{ margin-top: 0; }}
.banner pre, .banner code {{ color: var(--text); }}
.table-wrap {{ position: relative; overflow-x: auto; margin: 0.5rem 0 1rem; }}
table {{ border-collapse: collapse; width: 100%; min-width: 40rem; }}
table.narrow {{ min-width: 0; width: auto; }}
caption {{ text-align: left; font-weight: 600; padding: 0.25rem 0 0.5rem; }}
th, td {{ border: 1px solid var(--border); padding: 0.5rem 0.75rem; text-align: left; vertical-align: top;
  overflow-wrap: break-word; }}
td code, th code, .notes li, .banner li {{ overflow-wrap: anywhere; }}
thead th {{ background: var(--surface); }}
.sev {{ display: inline-block; padding: 0 0.5rem; border-radius: 0.25rem; font-weight: 700;
  font-size: 0.875rem; border: 1px solid transparent; white-space: nowrap; }}
{sev}
summary {{ cursor: pointer; color: var(--link); text-decoration: underline; }}
details[open] > summary {{ margin-bottom: 0.5rem; }}
dl {{ margin: 0; }}
dt {{ font-weight: 600; margin-top: 0.5rem; }}
dd {{ margin: 0; }}
pre {{ margin: 0.25rem 0; padding: 0.5rem; background: var(--code-bg); color: var(--text);
  white-space: pre-wrap; overflow-wrap: anywhere; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }}
.notes li {{ margin: 0.25rem 0; }}
.visually-hidden {{ position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden;
  clip: rect(0 0 0 0); white-space: nowrap; border: 0; }}
footer {{ margin-top: 3rem; padding-bottom: 2rem; border-top: 1px solid var(--border); }}
.print-only {{ display: none; }}
@media (forced-colors: active) {{ .sev, .banner {{ border: 1px solid CanvasText; }} }}
@media print {{
  :root {{ color-scheme: light; {_vars(THEME["light"])} }}
  .skip-link, nav, .screen-only {{ display: none; }}
  .print-only {{ display: block; }}
  .table-wrap {{ overflow: visible; }}
  table {{ min-width: 0; }}
  .sev {{ background: none; color: var(--text); border: 1px solid var(--text); }}
}}
"""


def _head(title: str) -> str:
    """The doctype, `<html lang>` and `<head>`: the CSP first, then the stylesheet."""
    return "\n".join((
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_e(CSP)}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="color-scheme" content="light dark">',
        f"<title>{_e(title)}</title>",
        f"<style>{_stylesheet()}</style>",
        "</head>",
    ))


def _badge(severity: Severity) -> str:
    return f'<span class="sev sev-{severity.value}">{severity.value.upper()}</span>'


def _rule_cell(rule_id: str) -> str:
    """The rule id as a row header, linked to its page when it has one."""
    page = help_uri(rule_id)
    text = _e(rule_id)
    return f'<th scope="row"><a href="{_e(page)}">{text}</a></th>' if page else f'<th scope="row">{text}</th>'


def _table(caption: str, head: Iterable[str], rows: list[str], table_id: str = "", caption_id: str = "") -> str:
    cols = "".join(f'<th scope="col">{_e(h)}</th>' for h in head)
    ident = f' id="{table_id}"' if table_id else ""
    cap_ident = f' id="{caption_id}"' if caption_id else ""
    return (
        f"<table{ident}>\n<caption{cap_ident}>{_e(caption)}</caption>\n"
        f"<thead><tr>{cols}</tr></thead>\n<tbody>\n" + "\n".join(rows) + "\n</tbody>\n</table>"
    )


#: `table_region`'s `label` for a region named by its table's caption.
BY_CAPTION = ""


def _wrapped(table_id: str, label: str, caption: str, head: Iterable[str], rows: list[str]) -> str:
    """A table in a scroll region a keyboard can reach and scroll.

    The region is named by the heading whose id is `label`, so the name is not
    the caption read twice; or, with `label` `BY_CAPTION`, by the caption, where
    the heading would repeat the name of the section or control around it.
    """
    caption_id = f"{table_id}-caption" if label == BY_CAPTION else ""
    return (
        f'<div class="table-wrap" role="region" aria-labelledby="{label or caption_id}" tabindex="0">\n'
        f"{_table(caption, head, rows, table_id, caption_id)}\n</div>"
    )


def time_element(moment: datetime) -> str:
    """`moment` in UTC as a `<time>`: ISO 8601 in `datetime`, "2026-12-07 09:30 UTC" as its text."""
    when = moment.astimezone(timezone.utc)
    return f'<time datetime="{when.strftime("%Y-%m-%dT%H:%M:%SZ")}">{when.strftime("%Y-%m-%d %H:%M")} UTC</time>'


def _header(result: ScanResult, project_root: Path | None, started: datetime | None) -> str:
    if result.scope == "machine":
        what = "this machine's agent configs"
    else:
        what = (Path(project_root).name if project_root is not None else "") or "the scanned directory"
    return (
        '<header>\n'
        f'<p class="tool">AgentAuditKit {_e(__version__)}</p>\n'
        f"<h1>Security scan of {_e(what)}</h1>\n"
        f'<p class="meta">Scanned {time_element(started or datetime.now(timezone.utc))}.</p>\n'
        "</header>"
    )


def _nav(by_severity: dict[Severity, list[Finding]], suppressed: int) -> str:
    items = ['<li><a href="#summary">Summary</a></li>', '<li><a href="#by-rule">Findings by rule</a></li>']
    items += [
        f'<li><a href="#findings-{s.value}">{_TITLES[s]} ({len(found)})</a></li>'
        for s, found in by_severity.items() if found
    ]
    if suppressed:
        items.append(f'<li><a href="#suppressed">Suppressed ({suppressed})</a></li>')
    return '<nav aria-label="Report sections">\n<ul>\n' + "\n".join(items) + "\n</ul>\n</nav>"


def _banner(result: ScanResult) -> str:
    """The incomplete-scan section at the top of `<main>`, or nothing. The page is
    static, so it is a labelled section, not a live region; the `<title>` and the
    summary's Result row say the same and link here."""
    if not result.incomplete:
        return ""
    records = [f for f in result.findings if is_incomplete_record(f)]
    items = "\n".join(
        f"<li><code>{_e(f.rule_id)}</code> <code>{_e(location(f))}</code>: {_e(f.evidence)}</li>" for f in records
    )
    return (
        '<section id="incomplete" class="banner" aria-labelledby="incomplete-heading">\n'
        '<h2 id="incomplete-heading">This scan is incomplete</h2>\n'
        f"<p>{_plural(len(records), 'part')} of the scan did not finish (a scanner stopped, a file was refused, or "
        "<code>--llm-scan</code> or <code>--live</code> left something out). The rules they own may be missing "
        "findings, so this report is not a clean result.</p>\n"
        f"<ul>\n{items}\n</ul>\n</section>"
    )


def _gate_text(found: list[Finding], fail_on: str) -> str:
    if fail_on == "none":
        return "--fail-on none: no finding fails the build"
    failing = sum(1 for f in found if fails_gate(f, fail_on))
    verb = "fails" if failing == 1 else "fail"
    return f"--fail-on {fail_on}: {_plural(failing, 'finding')} {verb} the build"


def _summary(result: ScanResult, found: list[Finding], min_severity: Severity, fail_on: str) -> str:
    counts = {s: sum(1 for f in result.findings if f.severity == s and not is_incomplete_record(f)) for s in SEVERITIES}
    status = 'Incomplete (<a href="#incomplete">what did not finish</a>)' if result.incomplete else "Complete"
    rows = [("Result", status)]
    rows += [(_TITLES[s], str(n)) for s, n in counts.items()]
    rows += [(k, _e(v)) for k, v in (
        (f"Listed below ({min_severity.value} and above)", str(len(found))),
        ("Files scanned", str(result.files_scanned)),
        ("Agent configuration files", str(result.agent_surface_files)),
        ("Rules evaluated", str(result.rules_evaluated)),
        ("Scan time", f"{result.scan_duration_ms / 1000:.1f} s"),
        ("Build gate", _gate_text(found, fail_on)),
        ("Suppressed", suppressed_summary(result) or "0"),
    )]
    # Every value is escaped above or is markup written here.
    body = "\n".join(f'<tr><th scope="row">{_e(k)}</th><td>{v}</td></tr>' for k, v in rows)
    return (
        '<table id="summary-table" class="narrow">\n<caption>Scan summary</caption>\n'
        '<thead><tr><th scope="col">Measure</th><th scope="col">Value</th></tr></thead>\n'
        f"<tbody>\n{body}\n</tbody>\n</table>"
    )


def _notes(result: ScanResult, min_severity: Severity, project_name: str) -> str:
    lines = list(stale_feed_warnings(result.data_feeds))
    notice = no_agent_surface_notice(result, min_severity, project_name or None)
    if notice:
        lines.append(notice)
    hidden = advisory_hidden(result)
    if hidden:
        # The page's own sentence, not `notices.advisory_hidden_line`: the shared
        # surfaces word it for a terminal.
        lines.append(
            f"{_plural(hidden, 'advisory finding')} hidden and not counted above (posture checks that fire on "
            "nearly every config). Run the scan with `--include-advisory` to list them."
        )
    if result.policy:
        # The page's own sentence, as for the advisory count: `notices.policy_line`
        # is worded for a terminal.
        # The name and source are the policy author's text: a backtick in either would
        # pair with the hash's and shift the `<code>` spans, so they lose theirs. A local
        # path shows its file name only, as the page names the scanned directory.
        policy = result.policy
        name = str(policy["name"]).replace("`", "'")
        source = str(policy["source"])
        source = (source if "://" in source else PurePath(source).name).replace("`", "'")
        lines.append(
            f"Run under the org policy {name} (SHA-256 `{policy['sha256'][:8]}`, from "
            f"`{source}`): {_plural(int(policy['clamps']), 'setting')} held to the policy's floor and "
            f"{_plural(int(policy['overrides']), 'severity override')} applied."
        )
    below = sum(1 for f in result.findings if f.severity < min_severity and not is_incomplete_record(f))
    if below:
        verb = "is" if below == 1 else "are"
        lines.append(f"{_plural(below, 'finding')} below {min_severity.value} {verb} counted above, not listed.")
    lines += analysis_notes(result.analysis)
    if not lines:
        return ""
    return '<ul class="notes">\n' + "\n".join(f"<li>{_with_code(line)}</li>" for line in lines) + "\n</ul>"


def _by_rule(found: list[Finding]) -> str:
    groups: dict[str, list[Finding]] = {}
    for finding in found:
        groups.setdefault(finding.rule_id, []).append(finding)
    order = sorted(groups.items(), key=lambda kv: (-kv[1][0].severity.numeric(), -len(kv[1]), kv[0]))
    rows = [
        f"<tr>{_rule_cell(rule_id)}<td>{_e(rule_title(items[0]))}</td><td>{_badge(items[0].severity)}</td>"
        f"<td>{len(items)}</td></tr>"
        for rule_id, items in order
    ]
    if not rows:
        return "<p>No finding at or above the severity floor.</p>"
    return _wrapped("by-rule-table", BY_CAPTION, "Open findings by rule, worst first",
                    ("Rule", "Title", "Severity", "Findings"), rows)


def _references(finding: Finding) -> str:
    refs = [
        *finding.cve_references,
        *(f"OWASP MCP {r}" for r in finding.owasp_mcp_references),
        *(f"OWASP Agentic {r}" for r in finding.owasp_agentic_references),
        *(f"OWASP Skills {r}" for r in finding.owasp_ast_references),
    ]
    return ", ".join(refs)


def _gate_line(finding: Finding, fail_on: str) -> str:
    from agent_audit_kit.rules.gating import gates_build, reason

    if not gates_build(finding.rule_id):
        return f"Reported, not gating: {reason(finding.rule_id)}"
    if fails_gate(finding, fail_on):
        return f"Fails the build at --fail-on {fail_on}"
    return "Does not fail the build" + ("" if fail_on == "none" else f" at --fail-on {fail_on}")


def _details(finding: Finding, fail_on: str) -> str:
    parts = [("What it means", _e(finding.description))]
    if finding.evidence:
        parts.append(("Evidence", f"<pre><code>{_e(finding.evidence)}</code></pre>"))
    if finding.remediation:
        parts.append(("Fix", _e(finding.remediation)))
    refs = _references(finding)
    if refs:
        parts.append(("References", _e(refs)))
    was = original_severity(finding)
    if was:
        parts.append(("Rule severity", _e(was.upper())))
    parts.append(("Build gate", _e(_gate_line(finding, fail_on))))
    body = "\n".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in parts)
    where = f"{finding.rule_id} at {location(finding)}"
    # The print-only copy prints the content expanded in every browser; on screen
    # it is display: none, so assistive technology meets the content once.
    return (
        f'<details class="screen-only"><summary>Show details<span class="visually-hidden"> for {_e(where)}'
        f"</span></summary>\n<dl>\n{body}\n</dl>\n</details>\n"
        f'<div class="print-only" hidden><dl>\n{body}\n</dl></div>'
    )


def _finding_row(finding: Finding, fail_on: str) -> str:
    return (
        f"<tr>{_rule_cell(finding.rule_id)}<td>{_e(rule_title(finding))}</td>"
        f"<td><code>{_e(location(finding))}</code></td><td>{_details(finding, fail_on)}</td></tr>"
    )


def _findings(by_severity: dict[Severity, list[Finding]], fail_on: str) -> str:
    out = ['<section id="findings" aria-labelledby="findings-heading">', '<h2 id="findings-heading">Findings</h2>']
    if not any(by_severity.values()):
        out.append("<p>No finding at or above the severity floor.</p>")
    for severity, found in by_severity.items():
        if not found:
            continue
        title = _TITLES[severity]
        out.append(f'<h3 id="findings-{severity.value}">{title} ({len(found)})</h3>')
        caption = f"{title} findings, {len(found)}"
        rows = [_finding_row(f, fail_on) for f in found]
        out.append(_wrapped(f"table-{severity.value}", f"findings-{severity.value}", caption,
                            ("Rule", "Title", "Location", "Details"), rows))
    out.append("</section>")
    return "\n".join(out)


def _suppressed(found: list[Finding]) -> str:
    if not found:
        return ""
    rows = [
        f"<tr>{_rule_cell(f.rule_id)}<td>{_badge(f.severity)}</td><td><code>{_e(location(f))}</code></td>"
        f"<td>{_e(suppression_reason(f.suppression) if f.suppression else 'suppressed')}</td></tr>"
        for f in found
    ]
    caption, head = f"Suppressed findings, {len(found)}", ("Rule", "Severity", "Location", "Accepted by")
    table = _wrapped("suppressed-table", BY_CAPTION, caption, head, rows)
    return (
        '<section id="suppressed" aria-labelledby="suppressed-heading">\n'
        f'<h2 id="suppressed-heading">Suppressed ({len(found)})</h2>\n'
        "<p>An <code>aak-ignore</code> comment, a waiver or the baseline accepted these findings, so no count, "
        "score or gate above includes them.</p>\n"
        f'<details class="screen-only"><summary>Show the {_plural(len(found), "suppressed finding")}</summary>\n'
        f"{table}\n</details>\n"
        f'<div class="print-only" hidden>\n{_table(caption, head, rows)}\n</div>\n</section>'
    )


#: The parts `aak inventory merge --format html` builds its page from
#: (`output/fleet_report.py`), so that page has this one's CSP, palettes, focus
#: ring and keyboard-reachable table regions.
page_head = _head
table_region = _wrapped


def _footer() -> str:
    return (
        "<footer>\n"
        f"<p>Written by AgentAuditKit {_e(__version__)}. This file loads nothing and runs no script; each rule id "
        f'links to its page in the <a href="{_e(DOCS_URL)}">AgentAuditKit documentation</a>.</p>\n'
        "</footer>"
    )


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    project_root: Path | None = None,
    started: datetime | None = None,
    fail_on: str = "none",
) -> str:
    """`result` as one self-contained HTML page.

    Args:
        result: The scan.
        min_severity: Findings below it are counted, not listed.
        project_root: The scanned directory; only its last part is shown.
        started: The scan's start, shown in the header; now when None.
        fail_on: The `--fail-on` threshold, to say which findings fail the build.
    """
    found = [f for f in reported(result, min_severity) if not is_incomplete_record(f)]
    by_severity = {s: [f for f in found if f.severity == s] for s in SEVERITIES}
    shown_suppressed = suppressed_shown(result, min_severity)
    project_name = Path(project_root).name if project_root is not None and result.scope != "machine" else ""
    title = f"AgentAuditKit report: {project_name}" if project_name else "AgentAuditKit report"
    parts = [
        _head(f"Incomplete scan: {title}" if result.incomplete else title),
        "<body>",
        '<a class="skip-link" href="#main">Skip to main content</a>',
        _header(result, project_root, started),
        _nav(by_severity, len(shown_suppressed)),
        '<main id="main" tabindex="-1">',
        _banner(result),
        '<section id="summary" aria-labelledby="summary-heading">',
        '<h2 id="summary-heading">Summary</h2>',
        _summary(result, found, min_severity, fail_on),
        _notes(result, min_severity, project_name),
        "</section>",
        '<section id="by-rule" aria-labelledby="by-rule-heading">',
        '<h2 id="by-rule-heading">Findings by rule</h2>',
        _by_rule(found),
        "</section>",
        _findings(by_severity, fail_on),
        _suppressed(shown_suppressed),
        "</main>",
        _footer(),
        "</body>",
        "</html>",
    ]
    return "\n".join(p for p in parts if p) + "\n"
