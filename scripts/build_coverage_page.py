#!/usr/bin/env python3
"""F3 — Build the public coverage page (`aak.dev/coverage`).

Reads every coverage source AAK ships with — two hand-made lists,
April 2026 MCP disclosures and AI attack types — and emits a static HTML matrix at
`site/coverage/index.html` (gh-pages target).

Each row links back to the rule documentation and the upstream
disclosure, and carries a detection label from
`agent_audit_kit.output.coverage_boundaries`: the covering rules' modes
(`static`, or the opt-in mode a rule needs), `static: gap (no rule yet)` for a
row no rule covers, and `dynamic: out of scope` for a catalog entry only a
running system can show. Re-runnable; the GitHub workflow at
`.github/workflows/coverage-page.yml` invokes this nightly.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date, datetime
from pathlib import Path

from agent_audit_kit import __version__
from agent_audit_kit.coverage import load_manifest, summarize as ox_summarize
from agent_audit_kit.output.coverage_boundaries import rule_mode
from agent_audit_kit.translators.prisma_airs import summarize as airs_summarize


REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "site" / "coverage"

# The latency figure is computed by the same code that writes docs/cve-latency.md,
# so the page and the doc can never quote different numbers for the same window.
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from cve_latency import WindowStats, window_stats  # noqa: E402


_HTML_HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AAK Coverage Matrix — v{version}</title>
<meta name="viewport" content="width=device-width,initial-scale=1" />
<style>
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem auto; max-width: 1080px; color: #111; }}
  h1, h2 {{ font-weight: 600; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }}
  th, td {{ border: 1px solid #d0d7de; padding: 6px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f6f8fa; }}
  .ok {{ color: #1a7f37; }}
  .miss {{ color: #cf222e; }}
  .runtime {{ color: #57606a; font-style: italic; }}
  code {{ font-size: 0.9em; }}
  .meta {{ color: #57606a; font-size: 0.9em; }}
</style>
</head>
<body>
<h1>AAK coverage — v{version}</h1>
<p class="meta">Static matrix. Generated nightly. Source manifests under
<code>agent_audit_kit/data/</code>.</p>
<p>The Detection column says whether a default scan judges a row
(<code>static</code>), whether the covering rule needs an opt-in mode, or whether
the row is out of scope. What AAK does not do, and what it offers instead:
<a href="{out_of_scope_url}">out-of-scope register</a>.</p>
"""

#: The out-of-scope register on the docs site (docs/coverage/out-of-scope.md).
OUT_OF_SCOPE_URL = "https://sattyamjjain.github.io/agent-audit-kit/docs/coverage/out-of-scope/"

_GAP = "static: gap (no rule yet)"


def _detection(rule_ids: list[str]) -> str:
    """The distinct detection labels of the covering rules, in their order."""
    modes: list[str] = []
    for rule_id in rule_ids:
        mode = rule_mode(rule_id)
        if mode not in modes:
            modes.append(mode)
    return "; ".join(modes) or _GAP


def _render_ox(summary: dict) -> str:
    rows = []
    for entry in summary["entries"]:
        mark = "<span class='ok'>covered</span>" if entry["covered"] else "<span class='miss'>missing</span>"
        rules = ", ".join(f"<code>{r}</code>" for r in entry["rules"]) or "—"
        rows.append(
            f"<tr><td>{entry['cve']}</td><td>{entry['title']}</td>"
            f"<td>{mark}</td><td>{_detection(entry['rules'])}</td><td>{rules}</td></tr>"
        )
    return (
        f"<h2>April 2026 MCP disclosures ({summary['covered']}/{summary['total']} "
        f"= {summary['coverage_pct']}%)</h2>"
        "<p>AgentAuditKit put this list together. OX Security did not publish, review or endorse it.</p>"
        "<table><tr><th>CVE / disclosure</th><th>Title</th><th>Status</th><th>Detection</th>"
        "<th>Covering rule(s)</th></tr>"
        + "".join(rows)
        + "</table>"
    )


def _render_airs(summary: dict) -> str:
    rows = []
    for entry in summary["entries"]:
        mark, detection = _airs_status(entry)
        rules = ", ".join(f"<code>{r}</code>" for r in entry["aak_rule_ids"]) or "—"
        rows.append(
            f"<tr><td>{entry['airs_attack_id']}</td><td>{entry['title']}</td>"
            f"<td>{mark}</td><td>{detection}</td><td>{rules}</td></tr>"
        )
    return (
        f"<h2>AI attack types "
        f"({summary['covered']}/{summary['total_static']} static-relevant "
        f"= {summary['coverage_pct']}%)</h2>"
        "<p>This is AgentAuditKit's own list. No Palo Alto Networks source was found for its ids or titles, "
        "and it says nothing about Prisma AIRS.</p>"
        "<table><tr><th>Attack ID</th><th>Title</th><th>Status</th><th>Detection</th>"
        "<th>Covering rule(s)</th></tr>"
        + "".join(rows)
        + "</table>"
    )


def _airs_status(entry: dict) -> tuple[str, str]:
    """The status cell and the detection label of one row of the attack types list.

    The catalog marks some attacks `runtime-only`: only a running system shows
    them, so the row says `dynamic: out of scope`, the label the OWASP pages use
    for the same boundary. A `catalog-private` entry's details are not public,
    so AAK cannot say what a scan of files could judge of it.
    """
    status = entry["status"]
    if status == "covered" and entry["aak_rule_ids"]:
        return "<span class='ok'>covered</span>", _detection(entry["aak_rule_ids"])
    if status == "runtime-only":
        return "<span class='runtime'>out of scope</span>", "dynamic: out of scope"
    if status == "catalog-private":
        return (
            "<span class='runtime'>catalog-private</span>",
            "not assessed: the catalog entry is not public",
        )
    return "<span class='miss'>uncovered</span>", _GAP


# --- CVE response latency -----------------------------------------------------
#
# A coverage matrix says which CVEs have a rule. It says nothing about how long
# the rule took to arrive, and this project retired its public 48-hour SLA
# because a promise is the wrong instrument. A published, recomputed number is
# the right one.
#
# The figure carries its own denominator and its own computed-on date. The date
# is not decoration: `--check` fails the build once it is more than
# MAX_FIGURE_AGE_DAYS old, so a page that quietly stops being rebuilt says so
# instead of going on displaying a number from an unknown past. Same instrument
# the README's MCP Security Index line uses, deliberately, so the two surfaces
# cannot disagree about what "current" means.

LATENCY_WINDOW_DAYS = 90
MAX_FIGURE_AGE_DAYS = 7

_COMPUTED_ON_RE = re.compile(
    r"<!--\s*cve-latency-computed-on:\s*(\d{4}-\d{2}-\d{2})\s*-->"
)


def _latency_stats() -> "WindowStats | None":
    return window_stats(LATENCY_WINDOW_DAYS)


def _render_latency(stats: "WindowStats | None") -> str:
    head = "<h2>CVE response latency</h2>"
    if stats is None:
        return (
            f"{head}\n<p class=\"runtime\">No CVE published in the trailing "
            f"{LATENCY_WINDOW_DAYS} days has a recorded rule-ship date, so there "
            "is nothing to report. A figure would be a statistic over an empty "
            "sample.</p>\n"
        )
    backlog = (
        ""
        if not stats.backlog_n
        else (
            f" {stats.backlog_n} of them shipped more than 30 days after "
            "publication and are backlog rather than fresh response."
        )
    )
    pre_covered = (
        ""
        if not stats.pre_covered_n
        else (
            f" A further {stats.pre_covered_n} CVE(s) in this window were already "
            "covered when NVD published them, so they have no turnaround to "
            "measure and are not counted here."
        )
    )
    return (
        f"{head}\n"
        f"<!-- cve-latency-computed-on: {stats.computed_on.isoformat()} -->\n"
        "<p>Days from NVD publication to the commit that shipped the rule, for "
        f"CVEs published in the trailing {stats.window_days} days. Computed from "
        "<code>CHANGELOG.cves.md</code>; every underlying row is listed in "
        "<code>docs/cve-latency.md</code>.</p>\n"
        "<table>\n"
        "<tr><th>Median</th><th>p90 (nearest-rank)</th><th>Sample (n)</th>"
        "<th>Computed on</th></tr>\n"
        f"<tr><td>{stats.median_days:.1f} days</td>"
        f"<td>{stats.p90_days} days</td>"
        f"<td>{stats.n}</td>"
        f"<td>{stats.computed_on.isoformat()}</td></tr>\n"
        "</table>\n"
        f"<p class=\"runtime\">n is printed because a median over a handful of "
        f"CVEs is not a median.{backlog}{pre_covered} This is a measurement, "
        "not a service level: AgentAuditKit publishes no CVE-response SLA.</p>\n"
    )


def check_figure_freshness() -> int:
    """Fail when the committed page's computed-on date has gone stale.

    Rebuilding always stamps today, so checking the freshly built page would
    prove nothing. This reads what is committed.
    """
    out = OUT_DIR / "index.html"
    if not out.is_file():
        print(f"{out} has not been built", file=sys.stderr)
        return 1
    found = _COMPUTED_ON_RE.search(out.read_text(encoding="utf-8"))
    if not found:
        print(
            "the coverage page carries no cve-latency-computed-on marker; the "
            "latency figure must state when it was computed",
            file=sys.stderr,
        )
        return 1
    computed = datetime.strptime(found.group(1), "%Y-%m-%d").date()
    age = (date.today() - computed).days
    if age > MAX_FIGURE_AGE_DAYS:
        print(
            f"coverage page CVE-latency figure was computed {computed.isoformat()} "
            f"({age} days ago, limit {MAX_FIGURE_AGE_DAYS}). Either the nightly "
            "coverage-page workflow has stopped running, or its pull request from "
            "bot/coverage-page has not been merged in over a week; merge it, or "
            "check the workflow, before trusting the number on the page.",
            file=sys.stderr,
        )
        return 1
    print(f"coverage page latency figure is current (computed {computed}, {age}d ago)")
    return 0


def main(argv: "list[str] | None" = None) -> int:
    """Build the page, or with ``--check`` verify the committed one is fresh.

    ``argv`` defaults to EMPTY, not to ``sys.argv[1:]``: this is called directly
    from tests, and a default of ``sys.argv`` would parse pytest's own flags and
    exit. The entry point below passes the real argv. Same bug that made
    ``gen_owasp_coverage.py`` silently ignore every flag it was given.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify the committed page's latency figure is fresh; do not rebuild.",
    )
    args = parser.parse_args(argv or [])

    if args.check:
        return check_figure_freshness()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ox = ox_summarize(load_manifest("ox"))
    airs = airs_summarize()
    stats = _latency_stats()
    html = (
        _HTML_HEAD.format(version=__version__, out_of_scope_url=OUT_OF_SCOPE_URL)
        + _render_ox(ox)
        + _render_airs(airs)
        + _render_latency(stats)
        + "</body></html>\n"
    )
    out = OUT_DIR / "index.html"
    out.write_text(html, encoding="utf-8")
    (OUT_DIR / "ox.json").write_text(json.dumps(ox, indent=2), encoding="utf-8")
    (OUT_DIR / "prisma-airs.json").write_text(json.dumps(airs, indent=2), encoding="utf-8")
    latency = (
        "no CVE in window"
        if stats is None
        else f"latency median {stats.median_days}d p90 {stats.p90_days}d n={stats.n}"
    )
    print(
        f"wrote {out} (ox={ox['coverage_pct']}%, airs={airs['coverage_pct']}%, "
        f"{latency})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
