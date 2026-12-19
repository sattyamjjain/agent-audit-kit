"""docs/comparisons.md: what it says AAK can do agrees with the code, and what it
says about another tool carries the day it was checked and a link.

The page was reviewed on 2026-12-06, the day before 0.7.0 shipped, and for two
weeks it denied what 0.7.0 added. It said AAK could not list a live server's
tools (`aak scan --live` can), had no hook, MCP-server or plugin mode (`aak
hook`, `aak mcp serve` and `integrations/plugin/` exist), read only project
configs (`aak discover` without a path and `aak scan --machine` read every
client's user and machine-wide ones), matched TS/JS and Rust by pattern only
(tree-sitter data flow covers eight languages) and had a VS Code extension on no
marketplace. Its "10/10" OWASP cells hid the parts of ASI06 and MCP08 no rule
reads, and it called the self-scan "PR-blocking", though it is not a required
check. Only the rule and framework counts had a guard
(tests/test_comparisons_page_counts.py), so nothing read the rest.

Three checks close that:

1. `CLAIMS` has one entry per capability the page states about AAK: a check
   against the code (`supported`), a pattern for the row labels it governs, and
   patterns the agent-audit-kit cell of every such row must match (`must`) and
   must not match (`must_not`, the old wrong wordings among them). Some `must`
   patterns come from the code, so a new taint language, advisory ecosystem or
   OWASP gap fails here until the page names it.
2. A table row about another tool (its table's header or its own first cell
   names one of `OTHER_TOOLS`) carries a YYYY-MM-DD date and an http(s) link,
   and so does each paragraph or list item that names one.
3. Wording the 2026-12-19 programme order rules out: "48h", "SLA", star counts,
   the rule total ahead of the first section, and "auditor-ready" or "evidence
   an auditor accepts" (a compliance mapping is not an audit opinion,
   kb/areas/benchmarks-and-research.md).

The mutation tests plant the old wrong cells into a copy of the page and show
the checker reports each one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import click
import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.advisory_feed import ADVISORY_ECOSYSTEMS
from agent_audit_kit.cli import cli
from agent_audit_kit.output.coverage_boundaries import BOUNDARIES
from agent_audit_kit.output.frameworks import FRAMEWORK_COUNT
from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_MCP
from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES
from agent_audit_kit.scanners._taint import LANGUAGES

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "comparisons.md"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
AAK_COLUMN = "agent-audit-kit"

#: Tools other than AAK the page may describe. A table row or prose block naming
#: one is a statement about that tool, so it needs a check date and a link.
OTHER_TOOLS = (
    "Snyk", "Invariant", "Cisco", "mcp-scanner", "skill-scanner", "a2a-scanner",
    "Ramparts", "Microsoft AGT", "AGT", "SkillSpector", "Aguara", "AgentShield",
    "Semgrep", "MCP-Shield", "mcp-context-protector", "mcp-watch", "Proximity",
    "Tencent", "GitLab", "Lakera", "Endor Labs", "GitGuardian", "Akto", "SnapLogic",
)
_TOOL_RE = re.compile(r"\b(?:" + "|".join(re.escape(tool) for tool in OTHER_TOOLS) + r")\b")
_DATE_RE = re.compile(r"\b20\d\d-[01]\d-[0-3]\d\b")
_LINK_RE = re.compile(r"\]\(https?://[^)\s]+\)")
_SEPARATOR_RE = re.compile(r"^:?-{3,}:?$")
_ITEM_RE = re.compile(r"^\s*(?:[-*]|\d+\.)\s")
_RULE_ID_RE = re.compile(r"\bAAK-[A-Z0-9]+(?:-[A-Z0-9]+)+\b")

#: Wording ruled out anywhere on the page, with the reason.
FORBIDDEN = {
    r"\b48 ?h(?:ours?)?\b": "a response-time promise (48h) nobody keeps",
    r"\bSLA\b": "an SLA nobody offers",
    r"(?i)\b\d[\d,.]*k? stars\b": "a star count quoted as a strength",
    r"(?i)auditor-ready": "a compliance mapping is not an audit opinion",
    r"(?i)auditor accepts": "a compliance mapping is not an audit opinion",
    r"(?i)tells an auditor": "a compliance mapping is not an audit opinion",
}


# ---------------------------------------------------------------------------
# Reading the page
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Row:
    """One body row of a markdown table, with its table's header."""

    line: int
    header: tuple[str, ...]
    cells: tuple[str, ...]

    @property
    def label(self) -> str:
        return self.cells[0] if self.cells else ""

    def aak_cell(self) -> str | None:
        """The agent-audit-kit cell, or None when the table has no such column."""
        index = _aak_index(self.header)
        if index is None:
            return None
        return self.cells[index] if index < len(self.cells) else ""


def _aak_index(header: tuple[str, ...]) -> int | None:
    for index, name in enumerate(header):
        if name.strip().lower() == AAK_COLUMN:
            return index
    return None


def _split(line: str) -> tuple[str, ...]:
    return tuple(cell.strip() for cell in line.strip().strip("|").split("|"))


def table_rows(text: str) -> list[Row]:
    """Every body row of every table in `text`, separator rows left out."""
    rows: list[Row] = []
    header: tuple[str, ...] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.lstrip().startswith("|"):
            header = None
            continue
        cells = _split(line)
        if header is None:
            header = cells
        elif not all(_SEPARATOR_RE.match(cell) for cell in cells):
            rows.append(Row(number, header, cells))
    return rows


def prose_blocks(text: str) -> list[tuple[int, str]]:
    """Each paragraph or list item outside tables and headings, with its first line."""
    blocks: list[tuple[int, str]] = []
    current: list[str] = []
    first = 0
    for number, line in enumerate([*text.splitlines(), ""], 1):
        stripped = line.strip()
        structural = not stripped or stripped.startswith(("|", "#"))
        if current and (structural or _ITEM_RE.match(line)):
            blocks.append((first, " ".join(current)))
            current = []
        if structural:
            continue
        if not current:
            first = number
        current.append(stripped)
    return blocks


# ---------------------------------------------------------------------------
# What the code supports
# ---------------------------------------------------------------------------


def _options(command: str) -> set[str]:
    return {opt for param in cli.commands[command].params for opt in getattr(param, "opts", ())}


def _live() -> bool:
    return all("--live" in _options(name) for name in ("scan", "pin", "verify"))


def _machine() -> bool:
    path_argument = next(p for p in cli.commands["discover"].params if p.name == "path")
    scopes = {surface.scope for client in surfaces.CLIENTS for surface in client.surfaces}
    return not path_argument.required and "--machine" in _options("scan") and {"user", "system"} <= scopes


def _hook() -> bool:
    names = {param.name for param in cli.commands["hook"].params}
    return {"host", "event"} <= names and "--fail-on" in _options("hook")


def _mcp_server() -> bool:
    group = cli.commands["mcp"]
    return isinstance(group, click.Group) and "serve" in group.commands


def _plugin() -> bool:
    return (REPO_ROOT / "integrations" / "plugin" / "plugin.json").is_file() and "integrate" in cli.commands


def _proxy_never_blocks() -> bool:
    return "never blocks" in (cli.commands["proxy"].help or "") and "--stdio" in _options("proxy")


def _vscode_published() -> bool:
    package = json.loads((REPO_ROOT / "vscode-extension" / "package.json").read_text(encoding="utf-8"))
    release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    return bool(package.get("publisher")) and "vsce publish" in release and "ovsx publish" in release


def _pin() -> bool:
    return {"pin", "verify", "watch"} <= set(cli.commands)


def _every_entry_mapped(ids: dict[str, object], field: str) -> bool:
    return all(any(entry in (getattr(rule, field) or ()) for rule in RULES.values()) for entry in ids)


def _gaps(ids: dict[str, object]) -> list[str]:
    """The entries with a part a static scan could judge but no rule does yet."""
    return [entry.split(":")[0] for entry in ids if any(facet.gap for facet in BOUNDARIES[entry])]


def _self_scan_not_required() -> bool:
    workflow = (WORKFLOWS / "self-scan.yml").read_text(encoding="utf-8")
    ruleset = json.loads((REPO_ROOT / ".github" / "ruleset-main-step-b.json").read_text(encoding="utf-8"))
    required = {
        check["context"]
        for rule in ruleset["rules"]
        for check in rule.get("parameters", {}).get("required_status_checks", [])
    }
    job_names = set(re.findall(r"^  [\w-]+:\n    name: (.+)$", workflow, re.M))
    return "pull_request:" in workflow and "fail-on: 'critical'" in workflow and bool(job_names) and not job_names & required


def _taint_languages() -> list[str]:
    """Each language `_taint.LANGUAGES` names, "TypeScript and JavaScript" as two."""
    return [part.strip() for shown in LANGUAGES.values() for part in shown.split(" and ")]


def _ecosystems() -> list[str]:
    """The advisory feed's ecosystems as the page names them (OSV's SwiftURL is Swift)."""
    return [{"SwiftURL": "Swift"}.get(name, name) for name in ADVISORY_ECOSYSTEMS]


def _named(word: str) -> str:
    return r"(?<![\w#])" + re.escape(word) + r"(?![\w#])"


@dataclass(frozen=True)
class Claim:
    """A capability the page states about AAK, and how the code shows it."""

    label: str
    supported: Callable[[], bool]
    must: tuple[str, ...]
    must_not: tuple[str, ...] = ()
    #: More `must` patterns, read from the code each time the page is checked.
    derived: Callable[[], tuple[str, ...]] = tuple

    def required(self) -> tuple[str, ...]:
        return (*self.must, *self.derived())


CLAIMS: dict[str, Claim] = {
    "live listing": Claim(
        r"(?i)\blive\b.*\b(?:server|tools?)\b", _live,
        must=(r"\bYes\b", r"--live"), must_not=(r"^No\b", r"(?i)cannot"),
    ),
    "machine discovery": Claim(
        r"(?i)machine-wide", _machine,
        must=(r"aak discover", r"--machine"),
        must_not=(r"^(?:No|Partial)\b", r"(?i)project configs", r"(?i)few home-directory"),
    ),
    "hook": Claim(
        r"(?i)hooks? (?:inside|in) (?:a )?coding agents?", _hook,
        must=(r"\bYes\b", r"aak hook"), must_not=(r"^No\b",),
    ),
    "mcp server": Claim(
        r"(?i)runs as an mcp server", _mcp_server,
        must=(r"\bYes\b", r"aak mcp serve"), must_not=(r"^No\b",),
    ),
    "plugin": Claim(
        r"(?i)^agent plugin", _plugin,
        must=(r"\bYes\b", r"integrations/plugin", r"aak integrate"), must_not=(r"^No\b",),
    ),
    "runtime enforcement": Claim(
        r"(?i)^runtime enforcement$", lambda: _hook() and _proxy_never_blocks(),
        must=(r"^Partial\b", r"aak hook", r"never blocks"), must_not=(r"^(?:Yes|No)\b",),
    ),
    "ide extension": Claim(
        r"(?i)\bIDE extension|VS Code extension", _vscode_published,
        must=(r"Visual Studio Marketplace", r"Open VSX"),
        must_not=(r"(?i)not on a marketplace", r"(?i)on no marketplace", r"(?i)source only", r"(?i)not published"),
    ),
    "source analysis": Claim(
        r"(?i)server source analysis|tool-handler data flow", lambda: bool(LANGUAGES),
        must=(r"Python",), derived=lambda: tuple(_named(name) for name in _taint_languages()),
        must_not=(r"TS/JS and Rust pattern", r"(?i)pattern matching"),
    ),
    "pin and drift": Claim(
        r"(?i)^(?:pin|tool pinning)", _pin,
        must=(r"aak pin", r"aak verify"), must_not=(r"^No\b",),
    ),
    "dependency advisories": Claim(
        r"(?i)dependency (?:advisories|CVEs)", lambda: bool(ADVISORY_ECOSYSTEMS),
        must=(r"OSV", r"NVD", r"offline"), derived=lambda: tuple(_named(name) for name in _ecosystems()),
    ),
    "owasp agentic": Claim(
        r"(?i)^owasp agentic top 10(?: coverage)?$",
        lambda: _every_entry_mapped(OWASP_AGENTIC, "owasp_agentic_references"),
        must=(r"every entry",), derived=lambda: tuple(_named(entry) for entry in _gaps(OWASP_AGENTIC)),
        must_not=(r"10/10", r"(?i)\bfull\b"),
    ),
    "owasp mcp": Claim(
        r"(?i)^owasp mcp top 10(?: coverage)?$",
        lambda: _every_entry_mapped(OWASP_MCP, "owasp_mcp_references"),
        must=(r"every entry",), derived=lambda: tuple(_named(entry) for entry in _gaps(OWASP_MCP)),
        must_not=(r"10/10", r"(?i)\bfull\b"),
    ),
    "compliance": Claim(
        r"(?i)^compliance", lambda: FRAMEWORK_COUNT > 0,
        must=(r"<!--\s*framework-count:total\s*-->", r"(?i)\bmapping"),
        must_not=(r"(?i)auditor",),
    ),
    "self-scan": Claim(
        r"(?i)self-scan", _self_scan_not_required,
        must=(r"not a required check",),
        must_not=(r"(?i)PR-blocking", r"(?i)(?<!not )\bblocks? (?:a |every )?(?:PR|pull request|merge)"),
    ),
}


def faults(text: str) -> list[str]:
    """Every agent-audit-kit cell on `text` that breaks the claim its row label names."""
    found: list[str] = []
    for row in table_rows(text):
        cell = row.aak_cell()
        if cell is None:
            continue
        for name, claim in CLAIMS.items():
            if not re.search(claim.label, row.label):
                continue
            for pattern in claim.required():
                if not re.search(pattern, cell):
                    found.append(f"line {row.line} ({name}): {row.label!r} does not say {pattern!r}: {cell!r}")
            for pattern in claim.must_not:
                if re.search(pattern, cell):
                    found.append(f"line {row.line} ({name}): {row.label!r} says {pattern!r}: {cell!r}")
    return found


def undated(text: str) -> list[str]:
    """Statements about another tool with no YYYY-MM-DD date or no http(s) link."""
    found: list[str] = []
    for row in table_rows(text):
        if not (_TOOL_RE.search(" ".join(row.header)) or _TOOL_RE.search(row.label)):
            continue
        joined = " | ".join(row.cells)
        if not (_DATE_RE.search(joined) and _LINK_RE.search(joined)):
            found.append(f"line {row.line}: table row {row.label!r} names another tool without a date and a link")
    for line, block in prose_blocks(text):
        if _TOOL_RE.search(block) and not (_DATE_RE.search(block) and _LINK_RE.search(block)):
            found.append(f"line {line}: {block[:80]!r} names another tool without a date and a link")
    return found


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def with_aak_cell(text: str, label: str, new: str) -> str:
    """`text` with the agent-audit-kit cell of the first row labelled `label` set to `new`."""
    lines = text.splitlines(keepends=True)
    for row in table_rows(text):
        index = _aak_index(row.header)
        if row.label == label and index is not None:
            cells = list(row.cells)
            cells[index] = new
            lines[row.line - 1] = "| " + " | ".join(cells) + " |\n"
            return "".join(lines)
    raise AssertionError(f"no table row labelled {label!r} with an {AAK_COLUMN} column")


# ---------------------------------------------------------------------------
# The page as it stands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(CLAIMS))
def test_the_code_supports_each_claim(name: str) -> None:
    assert CLAIMS[name].supported(), f"the code no longer supports the page's {name!r} claim"


@pytest.mark.parametrize("name", sorted(CLAIMS))
def test_each_claim_has_a_row_on_the_page(name: str) -> None:
    """A claim whose row is gone checks nothing, so its absence is a failure too."""
    rows = [row for row in table_rows(_page()) if row.aak_cell() is not None and re.search(CLAIMS[name].label, row.label)]
    assert rows, f"no {AAK_COLUMN} row on docs/comparisons.md matches {CLAIMS[name].label!r}"


def test_every_aak_cell_says_what_the_code_supports() -> None:
    assert faults(_page()) == []


def test_every_statement_about_another_tool_is_dated_and_linked() -> None:
    assert undated(_page()) == []


@pytest.mark.parametrize(("pattern", "reason"), sorted(FORBIDDEN.items()))
def test_page_avoids_ruled_out_wording(pattern: str, reason: str) -> None:
    match = re.search(pattern, _page())
    assert match is None, f"docs/comparisons.md says {match.group(0)!r}: {reason}"


def test_the_rule_total_is_not_the_lead_claim() -> None:
    lead = _page().split("\n## ", 1)[0]
    assert "rule-count:total" not in lead


def test_page_is_ascii() -> None:
    assert [char for char in _page() if ord(char) > 127] == []


def test_every_rule_id_on_the_page_is_registered() -> None:
    unknown = sorted(set(_RULE_ID_RE.findall(_page())) - set(RULES) - set(RETIRED_RULE_IDS))
    assert unknown == []


# ---------------------------------------------------------------------------
# The checker catches what the page used to say
# ---------------------------------------------------------------------------

#: (row label on today's page, the agent-audit-kit cell the 2026-12-06 page had)
OLD_CELLS = [
    ("Lists a live MCP server's tools", "No: reads the tools a config declares and saved `tools/list` output"),
    ("Machine-wide discovery", "Partial (`discover`)"),
    ("Hook inside a coding agent", "No"),
    ("Runs as an MCP server", "No"),
    ("Runtime enforcement", "No: `aak proxy` logs HTTP traffic and never blocks"),
    ("IDE extension", "Partial (VS Code and Zed, built from source, not on a marketplace)"),
    ("Server source analysis", "Partial (Python data flow; TS/JS and Rust pattern matching)"),
    ("OWASP Agentic Top 10", "10/10"),
    ("OWASP MCP Top 10", "10/10"),
    ("Self-scan", "`.github/workflows/self-scan.yml` (PR-blocking)"),
    ("Compliance frameworks", "<!-- framework-count:total -->15<!-- /framework-count --> auditor-ready PDFs"),
]


@pytest.mark.parametrize(("label", "old"), OLD_CELLS)
def test_checker_reports_each_old_wrong_cell(label: str, old: str) -> None:
    planted = with_aak_cell(_page(), label, old)
    assert planted != _page(), "the fixture did not change the page"
    assert faults(planted), f"the checker passed the old {label!r} cell {old!r}"


def test_checker_reports_the_old_row_under_its_old_label() -> None:
    """The 2026-12-06 wording, label and all, planted as a new row of the first table."""
    text = _page()
    old_row = "| Connects to a live MCP server and lists its tools | No | [Live enumeration](live.md) |\n"
    separator = "|---|---|---|\n"
    assert separator in text
    planted = text.replace(separator, separator + old_row, 1)
    assert any("Connects to a live MCP server" in fault for fault in faults(planted))


def test_checker_wants_a_new_taint_language_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """A language added to `_taint.LANGUAGES` fails until the page names it."""
    monkeypatch.setitem(LANGUAGES, "elixir", "Elixir")
    assert any("Elixir" in fault for fault in faults(_page()))


def test_checker_wants_every_owasp_gap_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """Dropping the gap from the cell is reported, so a "10/10" by omission fails too."""
    planted = with_aak_cell(_page(), "OWASP MCP Top 10", "Rules mapped to every entry")
    assert any("MCP08" in fault for fault in faults(planted))


def test_an_undated_statement_about_another_tool_is_reported() -> None:
    text = _page()
    row = next(row for row in table_rows(text) if row.label == "Aguara")
    lines = text.splitlines(keepends=True)
    lines[row.line - 1] = "| Aguara | Apache-2.0 | Offline by default. | [README](https://github.com/garagon/aguara) |\n"
    assert any("Aguara" in fault for fault in undated("".join(lines)))
    prose = text + "\nRamparts also ships a dashboard.\n"
    assert any("Ramparts also ships" in fault for fault in undated(prose))
