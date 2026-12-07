"""Run custom rules over a project: the scan's "Custom rules" step.

`engine.run_scan` calls `run` after its scanners, with the custom rules the run
keeps (`--rules` and `--exclude-rules` apply to them as to AAK's own). It is not a
registered scanner, so `SCANNER_COUNT` does not count it, but it is run as one: a
crash becomes an `AAK-INTERNAL-SCANNER-FAIL` finding, and a file it did not finish
is reported against that file.

Limits, each stated in docs/custom-rules.md and pinned by a test:

- a rule reports at most `MAX_FINDINGS_PER_FILE` findings in one file, and the
  custom rules of a scan at most `MAX_FINDINGS_PER_SCAN`; when a cap stops one, a
  `custom-rule-cap` notice (level note) says so;
- the patterns of one rule may spend `DOCUMENT_BUDGET` steps building matcher
  states on one file, and every rule together `SCAN_BUDGET`; past either, the file
  is reported as not evaluated, so a crafted pattern costs a bounded time and the
  scan says it is INCOMPLETE rather than pass.

A rule's own tests (the `X.test/` folder beside `X.yml`, `aak rule test`) are not
read by the custom rules: their annotated samples would report on themselves.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from agent_audit_kit.custom_rules.documents import Document, documents
from agent_audit_kit.custom_rules.model import (
    MAX_FINDINGS_PER_FILE,
    MAX_FINDINGS_PER_SCAN,
    MESSAGE_VALUE_CHARS,
    TEXT_FIELDS,
    CustomRule,
    make_custom_finding,
)
from agent_audit_kit.custom_rules.regex import Budget, BudgetExceeded
from agent_audit_kit.custom_rules.selectors import Leaf, leaves
from agent_audit_kit.models import Finding, Notice
from agent_audit_kit.scanners._helpers import find_line_numbers, refuse

__all__ = [
    "CAP_NOTICE",
    "DOCUMENT_BUDGET",
    "SCANNER_NAME",
    "SCAN_BUDGET",
    "CustomRun",
    "run",
    "scan",
    "tests_folder",
]

#: The name a crash or a refused file of this step is reported under.
SCANNER_NAME = "Custom rules"
#: The notice kind a cap writes.
CAP_NOTICE = "custom-rule-cap"
#: Matcher steps one rule may spend on one file, and all rules on one scan.
DOCUMENT_BUDGET = 5_000_000
SCAN_BUDGET = 100_000_000


@dataclass
class CustomRun:
    """What the custom rules found, the files they read, and what a cap stopped."""

    findings: list[Finding] = field(default_factory=list)
    files: set[str] = field(default_factory=set)
    notices: list[Notice] = field(default_factory=list)


def tests_folder(rule_file: Path) -> Path:
    """Where `aak rule test` reads the tests of `rule_file`: `X.test/` beside `X.yml`."""
    return rule_file.with_name(rule_file.stem + ".test")


def _tests_folders(rules: Sequence[CustomRule]) -> tuple[Path, ...]:
    out: dict[Path, None] = {}
    for rule in rules:
        if rule.file is not None:
            try:
                out.setdefault(tests_folder(rule.file).resolve(), None)
            except (OSError, RuntimeError):
                continue
    return tuple(out)


def _inside_any(path: Path, folders: tuple[Path, ...]) -> bool:
    if not folders:
        return False
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return False
    return any(folder in resolved.parents for folder in folders)


def _cut(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MESSAGE_VALUE_CHARS else text[: MESSAGE_VALUE_CHARS - 3] + "..."


def _default_evidence(doc: Document) -> str:
    f = doc.fields
    if doc.target == "mcp-server":
        launch = f.get("command")
        args = f.get("args")
        if isinstance(launch, str):
            words = [launch] + ([str(a) for a in args] if isinstance(args, list) else [])
            return _cut(f"server {f['name']} runs {' '.join(words)}")
        if isinstance(f.get("url"), str):
            return _cut(f"server {f['name']} at {f['url']}")
        return _cut(f"server {f['name']}")
    if doc.target == "hook":
        command = f.get("command")
        return _cut(f"{f['event']} hook runs {command}" if command else f"{f['event']} hook ({f.get('type') or 'no command'})")
    if doc.target == "skill":
        return _cut(f"skill {f['name']}")
    return _cut(f"{f['file']}")


def _each_leaf(rule: CustomRule) -> Leaf | None:
    if rule.target not in TEXT_FIELDS:
        return None
    return next((leaf for leaf in leaves(rule.match) if leaf.each_match), None)


def _hits(rule: CustomRule, doc: Document, each: Leaf | None, budget: Budget) -> list[tuple[int | None, str]]:
    """`(line, evidence)` for each finding the rule makes on the document; line None
    places the finding on the document's own line."""
    if not rule.match.test(doc.fields, budget):
        return []
    message = rule.message.render(doc.fields) if rule.message is not None else None
    if each is None:
        return [(None, message if message is not None else _default_evidence(doc))]
    text = doc.fields.get(TEXT_FIELDS[rule.target])
    lines = text.split("\n") if isinstance(text, str) else []
    out: list[tuple[int | None, str]] = []
    for index in each.matching_lines(doc.fields, budget):
        shown = message if message is not None else _cut(lines[index] if index < len(lines) else "")
        out.append((doc.first_line + index, shown))
    return out


def _place(pending: list[tuple[Finding, Document]]) -> None:
    """Give each finding on a whole document its line: the first anchor of its
    document found in its file, one lookup pass per file."""
    by_file: dict[str, list[tuple[Finding, Document]]] = {}
    for finding, doc in pending:
        by_file.setdefault(doc.display, []).append((finding, doc))
    for items in by_file.values():
        text = items[0][1].text
        keys = list(dict.fromkeys(anchor for _f, d in items for anchor in d.anchors))
        lines = find_line_numbers(text, keys) if text and keys else {}
        for finding, doc in items:
            line = next((lines[a] for a in doc.anchors if lines.get(a) is not None), None)
            if line is None and not doc.anchors and doc.target in TEXT_FIELDS:
                line = doc.line or 1
            finding.line_number = line


def run(
    project_root: Path,
    rules: Sequence[CustomRule],
    *,
    include_user_config: bool = False,
    surface_scope: str = "project",
) -> CustomRun:
    """Evaluate `rules` over the project's documents."""
    out = CustomRun()
    if not rules:
        return out
    docs = documents(
        project_root, {r.target for r in rules},
        include_user_config=include_user_config, surface_scope=surface_scope,
    )
    skipped = _tests_folders(rules)
    kept = {
        target: [d for d in found if not _inside_any(d.path, skipped)] for target, found in docs.items()
    }
    for found in kept.values():
        out.files.update(d.display for d in found)
    scan_budget = Budget(SCAN_BUDGET)
    counts: dict[tuple[str, str], int] = {}
    total = 0
    pending: list[tuple[Finding, Document]] = []
    for rule in rules:
        each = _each_leaf(rule)
        prefix = rule.scope + "/" if rule.scope else ""
        for doc in kept.get(rule.target, []):
            if total >= MAX_FINDINGS_PER_SCAN:
                break
            if prefix and not doc.display.startswith(prefix):
                continue  # a nested config's rule judges the files below that config alone
            try:
                hits = _hits(rule, doc, each, Budget(DOCUMENT_BUDGET, scan_budget))
            except BudgetExceeded:
                spent = scan_budget.left < 0
                limit = f"the scan's {SCAN_BUDGET:,}" if spent else f"its {DOCUMENT_BUDGET:,}"
                refuse(doc.path, f"custom rule {rule.rule_id}: its patterns needed more than {limit} matcher steps "
                                 "here, so it was not evaluated on this file")
                continue
            key = (rule.rule_id, doc.display)
            for line, evidence in hits:
                if counts.get(key, 0) >= MAX_FINDINGS_PER_FILE:
                    out.notices.append(Notice(
                        CAP_NOTICE,
                        f"{rule.rule_id} reported {MAX_FINDINGS_PER_FILE} findings in this file and stopped there: "
                        f"a custom rule reports at most {MAX_FINDINGS_PER_FILE} per file",
                        doc.display,
                    ))
                    break
                if total >= MAX_FINDINGS_PER_SCAN:
                    out.notices.append(Notice(
                        CAP_NOTICE,
                        f"custom rules reported {MAX_FINDINGS_PER_SCAN:,} findings and stopped: a scan reports at "
                        f"most {MAX_FINDINGS_PER_SCAN:,} custom findings",
                    ))
                    break
                finding = make_custom_finding(rule, doc.display, evidence, line)
                counts[key] = counts.get(key, 0) + 1
                total += 1
                out.findings.append(finding)
                if line is None:
                    pending.append((finding, doc))
        if total >= MAX_FINDINGS_PER_SCAN:
            break
    _place(pending)
    return out


def scan(project_root: Path, rules: Sequence[CustomRule]) -> tuple[list[Finding], set[str]]:
    """`run` in the scanner contract's shape: `(findings, files read)`."""
    result = run(project_root, rules)
    return result.findings, result.files
