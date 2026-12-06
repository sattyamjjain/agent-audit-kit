"""Text that explains a rule to a reader, rendered from the registry and the code.

Two readers print it: each rule's help page (`scripts/rule_pages.py`) and
`aak rule show` (`commands/rule.py`), which prints the same facts offline. The
parts both print come from one function each, so the page and the terminal
cannot disagree:

* `suppress_text`: how to suppress a finding of the rule. Whether an
  `aak-ignore` comment can do it comes from `suppression.policy.inline_allowed`,
  the same test the scan applies, so neither promises a comment the scan would
  refuse.
* `detection_text`: whether a default scan judges the rule or it needs an
  opt-in flag or command (`output.coverage_boundaries`).

`aak rule show` adds the rest of the rule (`render_text`, `render_markdown`,
`rule_to_dict`) and `aak rule list` filters the registry (`filter_rules`). None
of it reads anything but the registry and the tables beside it: no file, no
network.
"""

from __future__ import annotations

import difflib
import re
import textwrap
from collections.abc import Iterable, Mapping
from typing import Any

from agent_audit_kit.rules.links import DOCS_URL, help_uri, rule_help_uri
from agent_audit_kit.suppression.policy import inline_allowed, never_suppressed

__all__ = [
    "HOW_TO_PATH",
    "HOW_TO_URL",
    "MODES",
    "REFERENCE_LABELS",
    "close_matches",
    "detection_text",
    "filter_rules",
    "gating_text",
    "normalize_owasp",
    "owasp_ids",
    "references_text",
    "render_markdown",
    "render_retired_markdown",
    "render_retired_text",
    "render_text",
    "retired_to_dict",
    "rule_to_dict",
    "suppress_text",
]

#: The how-to page, from the docs root.
HOW_TO_PATH = "how-to/suppress-and-baseline.md"
#: The same page on the published site, for text read outside the docs build.
#: The site uses directory URLs, so `<page>.md` is served at `<page>/`.
HOW_TO_URL = DOCS_URL + HOW_TO_PATH[: -len(".md")] + "/"

_FENCE = "`" * 3

#: Each reference field, in reading order, and the name it is shown under. The
#: rule pages use the same names (`scripts/rule_pages.REFERENCE_LABELS`, held
#: equal to this by tests/test_rule_explain.py).
REFERENCE_LABELS: dict[str, str] = {
    "cve_references": "CVE",
    "owasp_mcp_references": "OWASP MCP Top 10",
    "owasp_agentic_references": "OWASP Agentic Top 10",
    "owasp_ast_references": "OWASP Agentic Skills Top 10",
    "adversa_references": "Adversa AI MCP Top 25 (AAK-defined ids)",
    "incident_references": "Incidents and advisories",
    "aicm_references": "CSA AI Controls Matrix (AICM)",
    "owasp_llm_references": "OWASP Top 10 for LLM Applications 2025",
    "atlas_references": "MITRE ATLAS",
    "cosai_mcp_references": "CoSAI MCP threats",
    "nist_ai_600_1_references": "NIST AI 600-1 (AAK labels for its twelve risks)",
    "maestro_references": "CSA MAESTRO layer",
}

#: Field -> `module.TABLE`, its id->title table under `agent_audit_kit.output`.
_TITLE_TABLES: dict[str, str] = {
    "owasp_mcp_references": "owasp_report.OWASP_MCP",
    "owasp_agentic_references": "owasp_report.OWASP_AGENTIC",
    "owasp_ast_references": "owasp_report.OWASP_AST",
    "adversa_references": "owasp_report.ADVERSA_TOP_25",
    "aicm_references": "taxonomies.CSA_AICM_TITLES",
    "owasp_llm_references": "taxonomies.OWASP_LLM_2025",
    "atlas_references": "taxonomies.MITRE_ATLAS",
    "cosai_mcp_references": "taxonomies.COSAI_MCP",
    "nist_ai_600_1_references": "taxonomies.NIST_AI_600_1",
    "maestro_references": "taxonomies.MAESTRO",
}

#: The OWASP reference fields `aak rule list --owasp` matches against.
_OWASP_FIELDS = ("owasp_mcp_references", "owasp_agentic_references", "owasp_ast_references")

#: Detection modes `aak rule list --mode` accepts.
MODES = ("static", "opt-in")


# --------------------------------------------------------------------------
# Shared with the rule pages
# --------------------------------------------------------------------------


def _waiver_yaml(rule_id: str) -> list[str]:
    return [
        f"{_FENCE}yaml",
        "# .agent-audit-kit.yml",
        "waivers:",
        f"  - rule: {rule_id}",
        "    path: path/to/the/file",
        "    reason: why this finding is accepted",
        "    owner: team@example.com",
        "    expires: 2027-12-31",
        _FENCE,
    ]


def suppress_text(rule_id: str, *, docs_prefix: str = "../", how_to_url: str | None = None) -> str:
    """Markdown for the "Suppress a finding" section of `rule_id`'s page.

    ``docs_prefix`` is the path from the page to the docs root, so the link to
    the how-to page resolves from where the page is built (`rules/<ID>.md`).
    ``how_to_url`` replaces that link outright, for text read outside the docs
    build (`aak rule show` passes `HOW_TO_URL`).
    """
    href = how_to_url if how_to_url is not None else f"{docs_prefix}{HOW_TO_PATH}"
    how_to = f"[Suppress findings and adopt a baseline]({href})"
    if never_suppressed(rule_id):
        # INCOMPLETE_RULE_IDS: hiding one would make an incomplete run read as a
        # clean one, so the scan refuses every suppression of it.
        return (
            "Nothing suppresses this finding: it says the scan did not cover what it was asked "
            "to cover, and an `aak-ignore` comment, a waiver or the baseline that hid it would make "
            "an incomplete run read as a clean one. `aak scan --allow-scanner-failure` keeps it from "
            f"failing the run on its own, and the finding is still reported. {how_to} covers the rest."
        )
    if inline_allowed(rule_id):
        lines = [
            "To accept one finding, add an `aak-ignore` comment on the flagged line, or in the "
            "comment block just above it, naming the rule and saying why:",
            "",
            f"{_FENCE}text",
            f"# aak-ignore: {rule_id} the reason this finding is accepted",
            _FENCE,
            "",
            "Use the comment marker of the file (`#`, `//` or `--`). JSON and Markdown have none "
            "AAK reads, so a finding there takes a waiver in `.agent-audit-kit.yml`, with an owner "
            "and an end date:",
        ]
    else:
        lines = [
            "This rule judges text an agent reads, or a release a malware feed lists, and that text "
            "could carry a comment of its own, so an `aak-ignore` comment does not suppress it. "
            "Accept a finding with a waiver in `.agent-audit-kit.yml`, with an owner and an end date:",
        ]
    lines += [""] + _waiver_yaml(rule_id) + [
        "",
        "`path` and `fingerprint` (a prefix of the finding's fingerprint, which `aak scan -v` "
        f"prints) narrow the waiver to one file or one line. {how_to} covers waivers, the "
        "baseline and what each report shows.",
    ]
    return "\n".join(lines)


def detection_text(rule_id: str) -> str:
    """How the rule gets its answer, as Markdown: ``static``, or the opt-in it needs, and why.

    Read from `output.coverage_boundaries`, which the coverage pages and
    `docs/coverage.json` print the same labels from.
    """
    from agent_audit_kit.output.coverage_boundaries import rule_mode, rule_mode_note

    mode = rule_mode(rule_id)
    note = rule_mode_note(rule_id)
    if not note:
        return f"`{mode}`: a default `aak scan` judges it from files, offline."
    return f"`{mode}`. {note}"


# --------------------------------------------------------------------------
# The rest of a rule, for `aak rule show`
# --------------------------------------------------------------------------


def gating_text(rule_id: str) -> str:
    """The sentence for a rule that reports but fails no build yet, else ""."""
    from agent_audit_kit.rules.gating import gates_build, reason

    if gates_build(rule_id):
        return ""
    return (
        "Reported at its severity, but `--fail-on` (and `--ci`, the GitHub Action and "
        "`aak diff --fail-on-new`) does not count it: it is one of the "
        f"{reason(rule_id)}."
    )


def _title_tables() -> dict[str, Mapping[str, str]]:
    from agent_audit_kit.output import owasp_report, taxonomies

    modules = {"owasp_report": owasp_report, "taxonomies": taxonomies}
    tables: dict[str, Mapping[str, str]] = {}
    for field, qualified in _TITLE_TABLES.items():
        module_name, _, table = qualified.partition(".")
        tables[field] = getattr(modules[module_name], table, {})
    return tables


def references_text(rule: Any) -> list[tuple[str, str]]:
    """(label, values) for each non-empty reference field, each id with its title.

    A schema-4 field's label says whether a person reviewed the mapping, as the
    rule page does (`rules/taxonomy_map.py`).
    """
    tables = _title_tables()
    provenance = getattr(rule, "reference_provenance", None) or {}
    out: list[tuple[str, str]] = []
    for field_name, label in REFERENCE_LABELS.items():
        values = list(getattr(rule, field_name, []) or [])
        if not values:
            continue
        if provenance.get(field_name) == "derived":
            label += ", derived, not reviewed"
        elif provenance.get(field_name) == "reviewed":
            label += ", reviewed"
        titles = tables.get(field_name, {})
        shown = [f"{v} ({titles[v]})" if v in titles else v for v in values]
        out.append((label, ", ".join(shown)))
    custom = list(getattr(rule, "references", []) or [])
    if custom:
        out.append(("References", ", ".join(custom)))
    return out


def _verify(rule: Any) -> str:
    """The command that runs only this rule. A custom rule's file is named on it,
    unless `.agent-audit-kit.yml` already lists it."""
    if getattr(rule, "origin", "") == "custom":
        return f"aak scan . --custom-rules {getattr(rule, 'rule_file', '')} --rules {rule.rule_id}"
    return f"aak scan . --rules {rule.rule_id}"


def _docs(rule: Any) -> str:
    """The rule's page: AAK's own, a custom rule's `help-uri`, or where a custom rule comes from."""
    found = rule_help_uri(rule.rule_id)
    if found is not None:
        return found
    if getattr(rule, "origin", "") == "custom":
        return f"none: a custom rule from {getattr(rule, 'source', '') or 'a rule file'} with no help-uri"
    return help_uri(rule.rule_id)


def _value(v: Any) -> Any:
    return v.value if hasattr(v, "value") else v


def rule_to_dict(rule: Any) -> dict[str, Any]:
    """The rule's entry in `aak export-rules`, plus what `aak rule show` adds to it."""
    from agent_audit_kit.bundle import rule_entry
    from agent_audit_kit.output.coverage_boundaries import rule_mode
    from agent_audit_kit.rules.gating import gates_build

    entry = rule_entry(rule)
    entry.update({
        "helpUri": rule_help_uri(rule.rule_id) if getattr(rule, "origin", "") == "custom" else help_uri(rule.rule_id),
        "detection": rule_mode(rule.rule_id),
        "gating": gates_build(rule.rule_id),
        "inlineSuppressible": inline_allowed(rule.rule_id),
        "retired": False,
    })
    return entry


def retired_to_dict(rule_id: str, retired: Any) -> dict[str, Any]:
    """A retired id: what its help page says, and where that page is."""
    return {
        "rule_id": rule_id,
        "title": retired.title,
        "last_release": retired.last_release,
        "reason": retired.reason,
        "replacement": retired.replacement,
        "covered_by": list(retired.covered_by),
        "helpUri": help_uri(rule_id),
        "retired": True,
    }


def _paragraphs(text: str) -> list[str]:
    return [" ".join(p.split()) for p in re.split(r"\n\s*\n", text.strip()) if p.strip()]


def _wrap(text: str, width: int, indent: str = "  ") -> list[str]:
    """`text`'s paragraphs filled to `width`, indented, a blank line between them."""
    out: list[str] = []
    for i, para in enumerate(_paragraphs(text)):
        if i:
            out.append("")
        out.extend(textwrap.wrap(
            para, width=max(width, 40), initial_indent=indent, subsequent_indent=indent,
            break_long_words=False, break_on_hyphens=False,
        ) or [indent.rstrip()])
    return out


_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")


def _markdown_as_text(markdown: str, width: int) -> list[str]:
    """Markdown from `suppress_text` as terminal lines.

    Fenced blocks keep their lines, indented four spaces; a link prints its text
    and then its target; everything else is a paragraph filled to `width`.
    """
    out: list[str] = []
    paragraph: list[str] = []
    in_code = False

    def flush() -> None:
        if paragraph:
            if out and out[-1] != "":
                out.append("")
            text = _LINK_RE.sub(lambda m: f"{m.group(1)} ({m.group(2)})", " ".join(paragraph))
            out.extend(_wrap(text, width))
            paragraph.clear()

    for line in markdown.splitlines():
        if line.startswith(_FENCE):
            if not in_code:
                flush()
                if out and out[-1] != "":
                    out.append("")
            in_code = not in_code
            continue
        if in_code:
            out.append(f"    {line}".rstrip())
        elif line.strip():
            paragraph.append(line.strip())
        else:
            flush()
    flush()
    return out


def _how_to_fix(rule: Any) -> str:
    text = rule.remediation
    if rule.auto_fixable:
        text += "\n\n`aak fix` can apply this change for you; add `--dry-run` to preview it."
    return text


def _limitations(rule: Any) -> str:
    return (getattr(rule, "limitations", "") or "").strip() or (
        "None stated. The registry records no limitations for this rule; that is not a "
        "claim that it has none."
    )


def render_text(rule: Any, width: int = 100) -> str:
    """`aak rule show RULE-ID`: every section, filled to `width` columns."""
    severity = str(_value(rule.severity)).upper()
    lines = [f"{rule.rule_id}  {severity}  {_value(rule.category)}", rule.title]

    def section(name: str, body: list[str]) -> None:
        lines.extend(["", name])
        lines.extend(body)

    section("What it detects", _wrap(rule.description, width))
    section("How to fix", _wrap(_how_to_fix(rule), width))
    section("Limitations", _wrap(_limitations(rule), width))
    section("Detection", _wrap(detection_text(rule.rule_id), width))
    gating = gating_text(rule.rule_id)
    if gating:
        section("Gating", _wrap(gating, width))
    references = references_text(rule)
    section("References", [
        line for label, values in references for line in _wrap(f"{label}: {values}", width)
    ] or ["  None recorded."])
    section("Suppress", _markdown_as_text(suppress_text(rule.rule_id, how_to_url=HOW_TO_URL), width))
    section("Verify", [f"  {_verify(rule)}"])
    section("Docs", [f"  {_docs(rule)}"])
    return "\n".join(lines)


def render_markdown(rule: Any) -> str:
    """`aak rule show RULE-ID --format markdown`: the same sections, as Markdown."""
    severity = str(_value(rule.severity)).upper()
    out = [
        f"# {rule.rule_id}: {rule.title}",
        "",
        f"- **Severity:** {severity}",
        f"- **Category:** `{_value(rule.category)}`",
        f"- **Detection:** {detection_text(rule.rule_id)}",
        f"- **Docs:** {_docs(rule)}",
    ]
    gating = gating_text(rule.rule_id)
    if gating:
        out.append(f"- **Gating:** {gating}")
    sections = [
        ("What it detects", rule.description.strip()),
        ("How to fix", _how_to_fix(rule).strip()),
        ("Limitations", _limitations(rule)),
        ("References", "\n".join(f"- **{label}:** {values}" for label, values in references_text(rule))
         or "None recorded."),
        ("Suppress a finding", suppress_text(rule.rule_id, how_to_url=HOW_TO_URL)),
        ("Verify", f"{_FENCE}bash\n{_verify(rule)}\n{_FENCE}"),
    ]
    for name, body in sections:
        out += ["", f"## {name}", "", body]
    return "\n".join(out) + "\n"


def render_retired_text(rule_id: str, retired: Any, width: int = 100) -> str:
    """A retired id: when it left, why, and what covers it now."""
    lines = [f"{rule_id}  RETIRED  last shipped in {retired.last_release}", retired.title, ""]
    lines += ["Why it was retired"] + _wrap(retired.reason, width)
    lines += ["", "What covers it now"] + _wrap(retired.replacement, width)
    lines += [f"  {rid}" for rid in retired.covered_by]
    lines += ["", "Docs", f"  {help_uri(rule_id)}"]
    return "\n".join(lines)


def render_retired_markdown(rule_id: str, retired: Any) -> str:
    """`render_retired_text` as Markdown."""
    out = [
        f"# {rule_id}: {retired.title}",
        "",
        f"Retired. Last shipped in {retired.last_release}. Docs: {help_uri(rule_id)}",
        "",
        "## Why it was retired",
        "",
        retired.reason,
        "",
        "## What covers it now",
        "",
        retired.replacement,
    ]
    if retired.covered_by:
        out += [""] + [f"- {rid}" for rid in retired.covered_by]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# Finding rules, for `aak rule show` suggestions and `aak rule list`
# --------------------------------------------------------------------------


def close_matches(rule_id: str, known: Iterable[str], n: int = 3) -> list[str]:
    """Up to `n` known ids that look like `rule_id`, closest first, ties in id order.

    `difflib.get_close_matches` breaks ties by the reverse of the id, so a
    mistyped `AAK-MCP-01` suggested 019, 018 and 017 ahead of 001.
    """
    matcher = difflib.SequenceMatcher()
    matcher.set_seq2(rule_id.strip().upper())
    scored: list[tuple[float, str]] = []
    for candidate in known:
        matcher.set_seq1(candidate)
        if matcher.real_quick_ratio() >= 0.6 and matcher.quick_ratio() >= 0.6:
            score = matcher.ratio()
            if score >= 0.6:
                scored.append((score, candidate))
    return [c for _, c in sorted(scored, key=lambda sc: (-sc[0], sc[1]))[:n]]


def owasp_ids() -> list[str]:
    """Every id `--owasp` accepts: the three OWASP tables `owasp_report` holds."""
    from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_AST, OWASP_MCP

    return [*OWASP_MCP, *OWASP_AGENTIC, *OWASP_AST]


def normalize_owasp(value: str) -> str:
    """`ASI03`, `AST05`, `MCP07` or `MCP07:2025`, any case, as the registry writes it.

    Raises:
        ValueError: for an id in none of the three tables.
    """
    norm = value.strip().upper()
    if re.fullmatch(r"MCP\d{2}", norm):
        norm += ":2025"
    if norm not in owasp_ids():
        raise ValueError(value)
    return norm


def _default_scan_reports(rule_id: str) -> bool:
    """True when a default scan can report the rule (its mode is static, alone or first)."""
    from agent_audit_kit.output.coverage_boundaries import rule_mode

    mode = rule_mode(rule_id)
    return mode == "static" or mode.startswith("static;")


def _severity_rank(rule: Any) -> int:
    numeric = getattr(rule.severity, "numeric", None)
    return int(numeric()) if callable(numeric) else 0


def filter_rules(
    rules: Iterable[Any],
    *,
    categories: Iterable[str] = (),
    severities: Iterable[str] = (),
    owasp: Iterable[str] = (),
    cve: str | None = None,
    mode: str | None = None,
    fixable: bool = False,
    search: str | None = None,
) -> list[Any]:
    """The rules every given filter keeps, most severe first, then by id.

    A repeated filter keeps a rule that matches any of its values; different
    filters must all keep it. `owasp` takes ids `normalize_owasp` has already
    normalised. `mode` is "static" (a default scan can report the rule) or
    "opt-in" (only an opt-in flag, command or variable does).
    """
    cats = {c.lower() for c in categories}
    sevs = {s.lower() for s in severities}
    owasp_set = set(owasp)
    cve_id = cve.strip().upper() if cve else None
    needle = search.casefold() if search else None
    kept = []
    for rule in rules:
        if cats and str(_value(rule.category)) not in cats:
            continue
        if sevs and str(_value(rule.severity)) not in sevs:
            continue
        if owasp_set and not owasp_set.intersection(
            ref for field in _OWASP_FIELDS for ref in getattr(rule, field, []) or []
        ):
            continue
        if cve_id and cve_id not in {c.upper() for c in rule.cve_references}:
            continue
        if mode and (mode == "static") != _default_scan_reports(rule.rule_id):
            continue
        if fixable and not rule.auto_fixable:
            continue
        if needle and needle not in " ".join((rule.rule_id, rule.title, rule.description)).casefold():
            continue
        kept.append(rule)
    return sorted(kept, key=lambda r: (-_severity_rank(r), r.rule_id))
