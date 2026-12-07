"""Read and validate custom rule files, and find the ones a scan uses.

A rule file can come with the repository being scanned, so it is read as the
scanners read a repository's YAML: a regular file of at most `CONFIG_MAX_BYTES`,
through the bounded YAML loader. Every key is checked; an unknown key is an error,
not something ignored, so a misspelt `severity` cannot leave a rule at a level its
author did not write. Each problem is reported as `path:line: message`.

`load_rule_file` reads one file and raises `RuleFileError` listing the file's own
problems and each rule's first. `load_files` reads several, refusing a file whose rule ids repeat one already
loaded or that would take the scan past `MAX_RULES`, and keeps going: a scan reports
a refused file as `AAK-INTERNAL-SCANNER-FAIL` against it, so the run is INCOMPLETE
rather than silently missing its rules. `load_for_scan` is what `aak scan` calls:
the files `--custom-rules` names and those `custom-rules` names in
`.agent-audit-kit.yml`.

Where a config may point: its `custom-rules` entries are read relative to the config
file and must resolve, symlinks followed, inside the scanned project when the config
is the project's own (a repository cannot make a scan read a rule file elsewhere on
the machine), or inside the config file's own folder when `--config` names a file
outside the project. Paths given with `--custom-rules` are the caller's choice and
are read wherever they are.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_audit_kit.custom_rules import selectors as sel
from agent_audit_kit.custom_rules.model import (
    CATEGORIES,
    DEFAULT_CATEGORY,
    FIELDS,
    ID_RE,
    MAX_RULES,
    SCHEMA_VERSION,
    TARGETS,
    TEXT_FIELDS,
    CustomRule,
)
from agent_audit_kit.custom_rules.regex import UnsupportedPattern, compile_pattern
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, compose_yaml_all, load_yaml, read_text_capped

__all__ = [
    "CONFIG_KEY",
    "MAX_CONDITION_DEPTH",
    "MAX_FILES_PER_ENTRY",
    "MAX_LEAVES",
    "Loaded",
    "RuleFileError",
    "configured_entries",
    "load_files",
    "load_for_scan",
    "load_rule_file",
    "rule_files",
]

#: The `.agent-audit-kit.yml` key that names rule files.
CONFIG_KEY = "custom-rules"
#: How deep `all`, `any` and `not` may nest, and how many leaves one rule may hold.
MAX_CONDITION_DEPTH = 16
MAX_LEAVES = 100
#: The most rule files one `custom-rules` entry (a glob or a folder) may name.
MAX_FILES_PER_ENTRY = 200
#: The suffixes read from a folder named as an entry.
RULE_SUFFIXES = (".yml", ".yaml")

_TOP_KEYS = ("schemaVersion", "rules")
_RULE_KEYS = (
    "id", "title", "severity", "target", "category", "description", "remediation", "references",
    "owasp-mcp", "owasp-agentic", "owasp-ast", "gating", "help-uri", "match", "message",
)
_REQUIRED = ("id", "title", "severity", "target", "remediation", "match")
_LEAF_KEYS = frozenset(("path", "quantifier", "report", *sel.OPERATORS))
_SEVERITIES = tuple(s.value for s in Severity)
_STRING_OPERAND_CHARS = 512
_MAX_IN_ITEMS = 1_000
_MAX_REFERENCES = 20

_Where = tuple[Any, ...]


class RuleFileError(ValueError):
    """A rule file that cannot be used, with its problems: the file's own, and each rule's first."""

    def __init__(self, path: str, problems: Sequence[tuple[int | None, str]]) -> None:
        self.path = path
        self.problems = list(problems)
        super().__init__("\n".join(self.lines()))

    def lines(self) -> list[str]:
        return [f"{self.path}:{line}: {message}" if line else f"{self.path}: {message}" for line, message in self.problems]

    @property
    def reason(self) -> str:
        """The first problem, and how many more, as one line."""
        line, message = self.problems[0]
        where = f"line {line}: " if line else ""
        more = len(self.problems) - 1
        return f"{where}{message}" + (f" (and {more} more problem(s); `aak rule validate` lists them)" if more else "")


def _line_index(text: str, path: Path) -> dict[_Where, int]:
    """Where each key and item of the first document starts: `(key, index, ...) -> line`."""
    try:
        nodes = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return {}
    if not nodes:
        return {}
    index: dict[_Where, int] = {(): nodes[0].start_mark.line + 1}
    seen: set[int] = set()
    stack: list[tuple[Any, _Where]] = [(nodes[0], ())]
    while stack:
        node, where = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode):
                    child = (*where, key_node.value)
                    index.setdefault(child, key_node.start_mark.line + 1)
                    stack.append((value_node, child))
        elif isinstance(node, yaml.SequenceNode):
            for i, item in enumerate(node.value):
                child = (*where, i)
                index.setdefault(child, item.start_mark.line + 1)
                stack.append((item, child))
    return index


class _Checker:
    """Collects the problems of one file, each with the line of the key it is about."""

    def __init__(self, lines: dict[_Where, int]) -> None:
        self.lines = lines
        self.problems: list[tuple[int | None, str]] = []

    def line(self, where: _Where) -> int | None:
        for cut in range(len(where), -1, -1):
            found = self.lines.get(where[:cut])
            if found is not None:
                return found
        return None

    def fail(self, where: _Where, message: str) -> None:
        self.problems.append((self.line(where), message))


class _Invalid(Exception):
    """One rule's first problem has been recorded; skip the rest of that rule."""


def _string(check: _Checker, where: _Where, value: object, name: str, *, longest: int = 10_000) -> str:
    if not isinstance(value, str) or not value.strip():
        check.fail(where, f"{name} must be a non-empty string")
        raise _Invalid
    if len(value) > longest:
        check.fail(where, f"{name} is at most {longest:,} characters")
        raise _Invalid
    return value.strip()


def _strings(check: _Checker, where: _Where, value: object, name: str, *, most: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        check.fail(where, f"{name} must be a list of strings")
        raise _Invalid
    if len(value) > most:
        check.fail(where, f"{name} holds at most {most} entries")
        raise _Invalid
    return [v.strip() for v in value]


def _owasp(check: _Checker, where: _Where, value: object, name: str, table: Mapping[str, str]) -> tuple[str, ...]:
    out: list[str] = []
    for i, raw in enumerate(_strings(check, where, value, name, most=len(table))):
        norm = raw.upper()
        if name == "owasp-mcp" and len(norm) == 5:
            norm += ":2025"
        if norm not in table:
            check.fail((*where, i), f"{name}: {raw!r} is not an id AAK maps; valid ids: {', '.join(table)}")
            raise _Invalid
        out.append(norm)
    return tuple(out)


class _ConditionReader:
    """Turns a rule's `match` into a `Condition`, counting leaves and `report: each-match`."""

    def __init__(self, check: _Checker, target: str) -> None:
        self.check = check
        self.target = target
        self.leaves = 0
        self.each_match = 0

    def read(self, raw: object, where: _Where, depth: int, each_ok: bool) -> sel.Condition:
        check = self.check
        if depth > MAX_CONDITION_DEPTH:
            check.fail(where, f"all, any and not nest at most {MAX_CONDITION_DEPTH} levels deep")
            raise _Invalid
        if not isinstance(raw, dict) or not raw:
            check.fail(where, "a condition is a map: a leaf ({path: ..., <operator>: ...}) or one of all, any, not")
            raise _Invalid
        combinators = [k for k in ("all", "any", "not") if k in raw]
        if combinators:
            if len(raw) != 1:
                check.fail(where, f"{combinators[0]} must be the only key of its map")
                raise _Invalid
            key = combinators[0]
            value = raw[key]
            if key == "not":
                return sel.NotOf(self.read(value, (*where, key), depth + 1, False))
            if not isinstance(value, list) or not value:
                check.fail((*where, key), f"{key} takes a non-empty list of conditions")
                raise _Invalid
            children = tuple(
                self.read(item, (*where, key, i), depth + 1, each_ok and key == "all" and depth == 0)
                for i, item in enumerate(value)
            )
            return sel.AllOf(children) if key == "all" else sel.AnyOf(children)
        return self.leaf(raw, where, each_ok)

    def leaf(self, raw: dict[str, Any], where: _Where, each_ok: bool) -> sel.Leaf:
        check = self.check
        self.leaves += 1
        if self.leaves > MAX_LEAVES:
            check.fail(where, f"a rule holds at most {MAX_LEAVES} leaves")
            raise _Invalid
        unknown = sorted(str(k) for k in raw if k not in _LEAF_KEYS)
        if unknown:
            check.fail((*where, unknown[0]), f"unknown key {unknown[0]!r} in a leaf; a leaf takes path, one of "
                       f"{', '.join(sel.OPERATORS)}, and optionally quantifier and report")
            raise _Invalid
        ops = [k for k in sel.OPERATORS if k in raw]
        if len(ops) != 1:
            check.fail(where, "a leaf takes exactly one operator: " + ", ".join(sel.OPERATORS))
            raise _Invalid
        op = ops[0]
        try:
            selector = sel.parse_selector(raw.get("path"))
        except sel.SelectorError as exc:
            check.fail((*where, "path"), str(exc))
            raise _Invalid from None
        fields = FIELDS[self.target]
        if selector.field not in fields:
            check.fail((*where, "path"), f"{selector.field!r} is not a field of a {self.target} document; "
                       f"its fields are {', '.join(fields)}")
            raise _Invalid
        quantifier = raw.get("quantifier", "any")
        if quantifier not in ("any", "all"):
            check.fail((*where, "quantifier"), "quantifier is any or all")
            raise _Invalid
        operand, matcher = self.operand(op, raw[op], (*where, op))
        each = raw.get("report")
        if each is not None:
            text_field = TEXT_FIELDS.get(self.target)
            if each != "each-match":
                check.fail((*where, "report"), "report takes only each-match")
                raise _Invalid
            if op != "regex" or text_field is None or selector.text != text_field:
                check.fail((*where, "report"), "report: each-match goes on a regex leaf whose path is an "
                           "instruction's text or a skill's body")
                raise _Invalid
            if not each_ok:
                check.fail((*where, "report"), "report: each-match goes on the rule's match itself or on an "
                           "item of its top-level all")
                raise _Invalid
            self.each_match += 1
            if self.each_match > 1:
                check.fail((*where, "report"), "a rule takes at most one report: each-match leaf")
                raise _Invalid
        return sel.Leaf(selector, op, operand, quantifier, each is not None, matcher)

    def operand(self, op: str, value: object, where: _Where) -> tuple[Any, Any]:
        check = self.check
        if op == "exists":
            if not isinstance(value, bool):
                check.fail(where, "exists takes true or false")
                raise _Invalid
            return value, None
        if op == "in":
            if (not isinstance(value, list) or not value or len(value) > _MAX_IN_ITEMS
                    or not all(v is None or isinstance(v, (str, int, float, bool)) for v in value)):
                check.fail(where, f"in takes a list of 1 to {_MAX_IN_ITEMS:,} scalars")
                raise _Invalid
            return tuple(value), None
        if op in ("equals", "not-equals"):
            if value is not None and not isinstance(value, (str, int, float, bool)):
                check.fail(where, f"{op} takes a scalar: a string, a number, true, false or null")
                raise _Invalid
            return value, None
        if not isinstance(value, str) or (op not in ("regex", "not-regex") and not value):
            check.fail(where, f"{op} takes a non-empty string")
            raise _Invalid
        if len(value) > _STRING_OPERAND_CHARS:
            check.fail(where, f"{op} takes at most {_STRING_OPERAND_CHARS} characters")
            raise _Invalid
        if op in ("regex", "not-regex"):
            try:
                return value, compile_pattern(value)
            except UnsupportedPattern as exc:
                check.fail(where, f"{op} {value!r} is refused: {exc}")
                raise _Invalid from None
        return value, None


def _rule(check: _Checker, raw: object, where: _Where, source: str, file: Path) -> CustomRule:
    if not isinstance(raw, dict):
        check.fail(where, "each rule is a map")
        raise _Invalid
    unknown = sorted(str(k) for k in raw if k not in _RULE_KEYS)
    if unknown:
        check.fail((*where, unknown[0]), f"unknown key {unknown[0]!r}; a rule takes {', '.join(_RULE_KEYS)}")
        raise _Invalid
    missing = [k for k in _REQUIRED if k not in raw]
    if missing:
        check.fail(where, "missing " + ", ".join(missing))
        raise _Invalid
    rule_id = raw["id"]
    if not isinstance(rule_id, str) or not ID_RE.fullmatch(rule_id):
        check.fail((*where, "id"), f"id {rule_id!r} must be CUSTOM- then 3 to 81 capitals, digits or hyphens "
                   "(CUSTOM-ACME-NPX-001); AAK's own ids start AAK- and a custom rule can never take one")
        raise _Invalid
    title = _string(check, (*where, "title"), raw["title"], "title", longest=200)
    if "\n" in title:
        check.fail((*where, "title"), "title is one line")
        raise _Invalid
    severity = raw["severity"]
    if not isinstance(severity, str) or severity.lower() not in _SEVERITIES:
        check.fail((*where, "severity"), f"severity is one of {', '.join(_SEVERITIES)}")
        raise _Invalid
    target = raw["target"]
    if target not in TARGETS:
        check.fail((*where, "target"), f"target is one of {', '.join(TARGETS)}")
        raise _Invalid
    category = DEFAULT_CATEGORY[target]
    if raw.get("category") is not None:
        if raw["category"] not in CATEGORIES:
            check.fail((*where, "category"), f"category is one of {', '.join(CATEGORIES)}")
            raise _Invalid
        category = Category(raw["category"])
    description = _string(check, (*where, "description"), raw.get("description", title), "description")
    remediation = _string(check, (*where, "remediation"), raw["remediation"], "remediation")
    references = _strings(check, (*where, "references"), raw.get("references"), "references", most=_MAX_REFERENCES)
    from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_AST, OWASP_MCP

    owasp_mcp = _owasp(check, (*where, "owasp-mcp"), raw.get("owasp-mcp"), "owasp-mcp", OWASP_MCP)
    if owasp_mcp and target != "mcp-server":
        check.fail((*where, "owasp-mcp"), "owasp-mcp names MCP risks; only an mcp-server rule takes it")
        raise _Invalid
    owasp_agentic = _owasp(check, (*where, "owasp-agentic"), raw.get("owasp-agentic"), "owasp-agentic", OWASP_AGENTIC)
    owasp_ast = _owasp(check, (*where, "owasp-ast"), raw.get("owasp-ast"), "owasp-ast", OWASP_AST)
    gating = raw.get("gating", True)
    if not isinstance(gating, bool):
        check.fail((*where, "gating"), "gating is true or false")
        raise _Invalid
    help_uri = raw.get("help-uri") or ""
    if help_uri and (not isinstance(help_uri, str) or not help_uri.startswith(("https://", "http://"))
                     or len(help_uri) > 2048 or any(c.isspace() for c in help_uri)):
        check.fail((*where, "help-uri"), "help-uri is an http(s) URL")
        raise _Invalid
    reader = _ConditionReader(check, target)
    condition = reader.read(raw["match"], (*where, "match"), 0, True)
    message = None
    if raw.get("message") is not None:
        text = _string(check, (*where, "message"), raw["message"], "message", longest=1_000)
        try:
            message = sel.parse_message(text)
        except sel.SelectorError as exc:
            check.fail((*where, "message"), str(exc))
            raise _Invalid from None
        for placeholder in message.selectors:
            if placeholder.field not in FIELDS[target]:
                check.fail((*where, "message"), f"{{{placeholder.text}}}: {placeholder.field!r} is not a field of "
                           f"a {target} document")
                raise _Invalid
    return CustomRule(
        rule_id=rule_id, title=title, description=description, severity=Severity(severity.lower()),
        category=category, target=target, remediation=remediation, match=condition,
        references=tuple(references), owasp_mcp=owasp_mcp, owasp_agentic=owasp_agentic, owasp_ast=owasp_ast,
        gating=gating, help_uri=help_uri, message=message, source=source, line=check.line(where), file=file,
    )


def load_rule_file(path: Path, display: str | None = None) -> list[CustomRule]:
    """The rules of one rule file.

    Args:
        path: The file.
        display: How the file is named in findings and errors (the path as given).

    Raises:
        RuleFileError: the file cannot be read or holds any invalid rule.
    """
    shown = display if display is not None else str(path)
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES)
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise RuleFileError(shown, [(None, f"cannot be read: {reason}")]) from None
    try:
        data = load_yaml(text, path)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        problem = getattr(exc, "problem", None) or str(exc)
        raise RuleFileError(shown, [(line, f"not valid YAML: {problem}")]) from None
    check = _Checker(_line_index(text, path))
    if not isinstance(data, dict):
        raise RuleFileError(shown, [(1, f"a rule file is a map with schemaVersion: {SCHEMA_VERSION} and rules")])
    for key in sorted(str(k) for k in data if k not in _TOP_KEYS):
        check.fail((key,), f"unknown key {key!r}; a rule file takes schemaVersion and rules")
    if data.get("schemaVersion") != SCHEMA_VERSION:
        check.fail(("schemaVersion",), f"schemaVersion must be {SCHEMA_VERSION}")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        check.fail(("rules",), "rules must be a list of rules")
        raw_rules = []
    rules: list[CustomRule] = []
    seen: dict[str, int] = {}
    for i, raw in enumerate(raw_rules):
        try:
            rule = _rule(check, raw, ("rules", i), shown, path)
        except _Invalid:
            continue
        if rule.rule_id in seen:
            check.fail(("rules", i, "id"), f"{rule.rule_id} is defined twice in this file")
            continue
        seen[rule.rule_id] = i
        rules.append(rule)
    if check.problems:
        raise RuleFileError(shown, check.problems)
    return rules


@dataclass
class Loaded:
    """The rules a scan runs, and the rule files it could not use."""

    rules: list[CustomRule] = field(default_factory=list)
    #: A rule file not used, keyed by how it is named, with why: reported as
    #: AAK-INTERNAL-SCANNER-FAIL against it.
    refused: dict[str, str] = field(default_factory=dict)
    #: Lines for stderr: an entry that named no file.
    warnings: list[str] = field(default_factory=list)
    #: The rule files read, for `aak rule test` and the evaluator's test-folder skip.
    files: list[Path] = field(default_factory=list)


def load_files(files: Sequence[tuple[Path, str]], loaded: Loaded | None = None) -> Loaded:
    """Load each `(path, display)`, refusing a file that is invalid, repeats an id
    another file defines, or would take the total past `MAX_RULES`."""
    out = loaded if loaded is not None else Loaded()
    defined = {rule.rule_id: rule.source for rule in out.rules}
    for path, shown in files:
        if shown in out.refused or path in out.files:
            continue
        try:
            rules = load_rule_file(path, shown)
        except RuleFileError as exc:
            out.refused[shown] = exc.reason
            continue
        clash = next((r for r in rules if r.rule_id in defined), None)
        if clash is not None:
            out.refused[shown] = f"{clash.rule_id} is already defined in {defined[clash.rule_id]}"
            continue
        if len(out.rules) + len(rules) > MAX_RULES:
            out.refused[shown] = f"a scan loads at most {MAX_RULES} custom rules, and this file would pass that"
            continue
        out.rules.extend(rules)
        out.files.append(path)
        defined.update((r.rule_id, shown) for r in rules)
    return out


def configured_entries(config: Mapping[str, Any]) -> list[str]:
    """What `custom-rules` lists in a loaded `.agent-audit-kit.yml`.

    Raises:
        ValueError: the key holds something other than a path or a list of paths.
    """
    value = config.get(CONFIG_KEY)
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f"{CONFIG_KEY} in the config must be a path or a list of paths and globs (got {value!r})")
    return [v.strip() for v in value]


def _has_glob(entry: str) -> bool:
    return any(ch in entry for ch in "*?[")


def rule_files(entry: str, base: Path) -> list[Path]:
    """The files one entry names: a file, a folder's `*.yml` and `*.yaml`, or a glob
    relative to `base`, at most `MAX_FILES_PER_ENTRY` of them, sorted.

    Raises:
        FileNotFoundError: a file or folder entry that does not exist.
    """
    if _has_glob(entry):
        if Path(entry).is_absolute():
            anchor = Path(Path(entry).anchor)
            found = anchor.glob(Path(entry).relative_to(anchor).as_posix())
        else:
            found = base.glob(entry)
        return sorted(p for p in found if p.is_file())[:MAX_FILES_PER_ENTRY]
    target = Path(entry) if Path(entry).is_absolute() else base / entry
    if target.is_dir():
        return sorted(p for p in target.iterdir() if p.suffix in RULE_SUFFIXES and p.is_file())[:MAX_FILES_PER_ENTRY]
    if target.exists():
        return [target]
    raise FileNotFoundError(entry)


def _inside(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        return resolved == root or root in resolved.parents
    except (OSError, RuntimeError):
        return False


def _display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def load_for_scan(
    config: Mapping[str, Any],
    project_root: Path,
    *,
    config_path: str | None = None,
    cli_entries: Sequence[str] = (),
) -> Loaded:
    """The custom rules `aak scan` runs: `--custom-rules` first, then the config's.

    Args:
        config: The loaded `.agent-audit-kit.yml` (empty without one).
        project_root: The scanned directory.
        config_path: `--config`, when given; else the config is the project's own.
        cli_entries: The `--custom-rules` values.

    Raises:
        ValueError: a `--custom-rules` path that does not exist, or a malformed
            `custom-rules` value (`aak scan` exits 2).
    """
    loaded = Loaded()
    wanted: list[tuple[Path, str]] = []
    for entry in cli_entries:
        try:
            found = rule_files(entry, Path.cwd())
        except FileNotFoundError:
            raise ValueError(f"--custom-rules {entry}: no such file or folder") from None
        if not found:
            loaded.warnings.append(f"--custom-rules {entry} names no rule file")
        wanted.extend((p, p.as_posix() if Path(entry).is_absolute() else _display(p, Path.cwd())) for p in found)
    entries = configured_entries(config)
    if entries:
        config_file = Path(config_path) if config_path else project_root / ".agent-audit-kit.yml"
        base = config_file.parent
        root = project_root.resolve()
        fence = root if _inside(config_file, root) else base.resolve()
        source = config_path or ".agent-audit-kit.yml"
        for entry in entries:
            try:
                found = rule_files(entry, base)
            except FileNotFoundError:
                loaded.refused[_display(base / entry, project_root)] = (
                    f"{CONFIG_KEY} in {source} names it, and it does not exist"
                )
                continue
            if not found:
                loaded.warnings.append(f"{source}: {CONFIG_KEY} entry {entry} names no rule file")
            for path in found:
                shown = _display(path, project_root)
                if not _inside(path, fence):
                    where = "the scanned project" if fence == root else "the folder of the config that names it"
                    loaded.refused[shown] = f"it resolves outside {where}, so it is not read"
                    continue
                wanted.append((path, shown))
    return load_files(wanted, loaded)
