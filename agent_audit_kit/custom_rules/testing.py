"""`aak rule test`: run custom rules over annotated samples and compare.

The tests of `X.yml` live in the folder `X.test/` beside it, a small project tree
(`X.test/.mcp.json`, `X.test/CLAUDE.md`, `X.test/.claude/skills/s/SKILL.md`). A
comment line (`#`, `//`, `/* */` or `<!-- -->`) annotates the next line that is not
itself an annotation:

- `ruleid: ID[, ID]`: the rule must report on that line;
- `ok: ID`: the rule must not report there;
- `todoruleid: ID` and `todook: ID`: a known miss or a known false report, listed
  but never a failure.

A finding of a tested rule on a line no annotation names is a failure too. The
harness copies the tree to a temporary folder, replaces each annotation line with
an empty line (so line numbers hold and a JSON sample with `//` annotations parses),
runs only the file's rules, and compares `(rule, file, line)`. `--strict` also fails
a rule that no `ruleid:` or no `ok:` annotation tests.

The copy takes regular files only (a symlink is skipped), at most `MAX_FILES` of
them and `MAX_BYTES` in all; annotations are read in UTF-8 files of at most
`CONFIG_MAX_BYTES`.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.custom_rules.evaluate import run, tests_folder
from agent_audit_kit.custom_rules.loader import RuleFileError, load_rule_file
from agent_audit_kit.custom_rules.model import ID_RE, CustomRule
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, collecting_refusals, read_bytes_capped

__all__ = [
    "ANNOTATIONS",
    "MAX_BYTES",
    "MAX_FILES",
    "FileReport",
    "RuleReport",
    "RuleTestReport",
    "parse_annotation",
    "run_tests",
]

ANNOTATIONS = ("ruleid", "ok", "todoruleid", "todook")
#: The most files, and bytes, a test folder's copy takes.
MAX_FILES = 2_000
MAX_BYTES = 50_000_000
_COMMENTS = (("<!--", "-->"), ("/*", "*/"), ("//", ""), ("#", ""))


def parse_annotation(line: str) -> tuple[str, list[str]] | None:
    """`(kind, ids)` when `line` is an annotation comment, else None."""
    text = line.strip()
    for opener, closer in _COMMENTS:
        if not text.startswith(opener):
            continue
        body = text[len(opener):]
        if closer and body.endswith(closer):
            body = body[: -len(closer)]
        kind, colon, rest = body.strip().partition(":")
        ids = [part.strip() for part in rest.split(",") if part.strip()]
        if colon and kind.strip() in ANNOTATIONS and ids and all(ID_RE.fullmatch(i) for i in ids):
            return kind.strip(), ids
        return None
    return None


@dataclass
class RuleReport:
    rule_id: str
    expected: int = 0
    ok: int = 0
    failures: list[str] = field(default_factory=list)
    todo: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures

    def as_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id, "status": "pass" if self.passed else "fail", "expected": self.expected,
            "ok": self.ok, "failures": self.failures, "todo": self.todo,
        }


@dataclass
class FileReport:
    file: str
    error: list[str] = field(default_factory=list)
    rules: list[RuleReport] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"file": self.file, "error": self.error, "notes": self.notes,
                "rules": [r.as_dict() for r in self.rules]}


@dataclass
class RuleTestReport:
    files: list[FileReport] = field(default_factory=list)

    @property
    def invalid(self) -> int:
        return sum(1 for f in self.files if f.error)

    @property
    def failed(self) -> int:
        return sum(1 for f in self.files for r in f.rules if not r.passed)

    @property
    def total(self) -> int:
        return sum(len(f.rules) for f in self.files)

    @property
    def exit_code(self) -> int:
        """0 every rule passed, 1 a rule failed, 2 a rule file is invalid."""
        if self.invalid:
            return 2
        return 1 if self.failed else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": "rule-test-v1",
            "files": [f.as_dict() for f in self.files],
            "summary": {"rules": self.total, "passed": self.total - self.failed, "failed": self.failed,
                        "invalidFiles": self.invalid},
        }


@dataclass(frozen=True)
class _Mark:
    kind: str
    rule_id: str
    file: str
    line: int


def _copy(source: Path, target: Path, marks: list[_Mark]) -> list[str]:
    """Copy the test tree, blanking annotation lines; returns notes about what was left out."""
    notes: list[str] = []
    copied = size = 0
    base = os.fspath(source)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        rel_dir = os.path.relpath(dirpath, base)
        prefix = "" if rel_dir == os.curdir else rel_dir.replace(os.sep, "/") + "/"
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or not os.path.isfile(path):
                notes.append(f"{prefix}{name}: not a regular file, not copied")
                continue
            copied += 1
            try:
                data = read_bytes_capped(path, MAX_BYTES - size)
            except OSError:
                data = None
            size += len(data) if data is not None else 0
            if copied > MAX_FILES or data is None:
                notes.append(f"the test folder holds more than {MAX_FILES:,} files or {MAX_BYTES:,} bytes, or "
                             f"{prefix}{name} could not be read; the rest is not copied")
                return notes
            out = target / (prefix + name)
            out.parent.mkdir(parents=True, exist_ok=True)
            text = None
            if len(data) <= CONFIG_MAX_BYTES:
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
            if text is None:
                out.write_bytes(data)
                continue
            # Bytes, not write_text(newline=""): that keyword needs Python 3.10, and the
            # line endings must come through as written.
            out.write_bytes(_blank_annotations(text, prefix + name, marks).encode("utf-8"))
    return notes


def _blank_annotations(text: str, display: str, marks: list[_Mark]) -> str:
    lines = text.split("\n")
    waiting: list[tuple[str, str]] = []
    for i, line in enumerate(lines):
        found = parse_annotation(line)
        if found is not None:
            kind, ids = found
            waiting.extend((kind, rule_id) for rule_id in ids)
            lines[i] = "\r" if line.endswith("\r") else ""
            continue
        for kind, rule_id in waiting:
            marks.append(_Mark(kind, rule_id, display, i + 1))
        waiting = []
    return "\n".join(lines)


def _place(where: tuple[str, int | None]) -> tuple[str, int]:
    return where[0], where[1] or 0


def _judge(rules: Sequence[CustomRule], marks: list[_Mark], found: set[tuple[str, str, int | None]],
           strict: bool, report: FileReport) -> None:
    ids = {r.rule_id for r in rules}
    for mark in marks:
        if mark.rule_id not in ids:
            report.notes.append(f"{mark.file}:{mark.line}: {mark.kind}: {mark.rule_id} is not a rule of this file")
    for rule in rules:
        result = RuleReport(rule.rule_id)
        mine = [m for m in marks if m.rule_id == rule.rule_id]
        want: set[tuple[str, int | None]] = {(m.file, m.line) for m in mine if m.kind == "ruleid"}
        known: set[tuple[str, int | None]] = {(m.file, m.line) for m in mine if m.kind in ("todoruleid", "todook")}
        ok: set[tuple[str, int | None]] = {(m.file, m.line) for m in mine if m.kind == "ok"}
        got = {(f, line) for r, f, line in found if r == rule.rule_id}
        result.expected, result.ok = len(want), len(ok)
        for file, line in sorted(want - got, key=_place):
            result.failures.append(f"expected a finding at {file}:{line}")
        for file, line in sorted(got & ok, key=_place):
            result.failures.append(f"reported at {file}:{line}, which an ok: annotation marks clean")
        for file, line in sorted(got - want - ok - known, key=_place):
            result.failures.append(f"reported at {file}:{line}, which no annotation expects")
        for m in mine:
            if m.kind == "todoruleid":
                state = "now reported: change it to ruleid" if (m.file, m.line) in got else "known miss"
                result.todo.append(f"todoruleid at {m.file}:{m.line}: {state}")
            elif m.kind == "todook":
                state = "known false report" if (m.file, m.line) in got else "no longer reported: change it to ok"
                result.todo.append(f"todook at {m.file}:{m.line}: {state}")
        if strict and not want:
            result.failures.append("no ruleid: annotation tests it (--strict)")
        if strict and not ok:
            result.failures.append("no ok: annotation tests it (--strict)")
        report.rules.append(result)


def _test_file(path: Path, shown: str, strict: bool) -> FileReport:
    report = FileReport(shown)
    try:
        rules = load_rule_file(path, shown)
    except RuleFileError as exc:
        report.error = exc.lines()
        return report
    folder = tests_folder(path)
    if not folder.is_dir():
        report.notes.append(f"no {folder.name}/ folder beside it, so its rules are not tested")
        for rule in rules:
            failures = [f"no {folder.name}/ folder holds its tests (--strict)"] if strict else []
            report.rules.append(RuleReport(rule.rule_id, failures=failures))
        return report
    marks: list[_Mark] = []
    with tempfile.TemporaryDirectory(prefix="aak-rule-test-") as tmp:
        root = Path(tmp)
        report.notes.extend(_copy(folder, root, marks))
        with collecting_refusals() as refused:
            result = run(root, rules)
        for where, why in sorted(refused.items()):
            report.notes.append(f"{os.path.relpath(where, tmp)}: not read: {why}")
    found = {(f.rule_id, f.file_path, f.line_number) for f in result.findings}
    _judge(rules, marks, found, strict, report)
    return report


def run_tests(files: Sequence[tuple[Path, str]], *, strict: bool = False) -> RuleTestReport:
    """Test each `(rule file, how to name it)`."""
    report = RuleTestReport()
    for path, shown in files:
        report.files.append(_test_file(path, shown, strict))
    return report
