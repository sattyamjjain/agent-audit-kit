"""Gates that let the action through when they have nothing to say.

* AAK-POLICY-OPTIONAL-TRUST-001: a security check written `if x is False:` on a parameter that
  may be None, so None passes, or a trust parameter whose default is the passing value. A caller
  that never ran the check then reads the same as one that ran it and passed.
* AAK-HOOK-FAILOPEN-001: a Claude Code PreToolUse hook whose script can exit with a code other
  than 2 on an error. Only exit 2 blocks, and any other failure lets the call go ahead, so a gate
  that crashes opens. A hook whose script is not in the project fires too, unless the handler
  sets `onFailure` to block, when the program handed the path exits with a code other than 2 on a
  missing file (node, bun, deno, tsx, bash, a path run on its own) or the command line skips the
  script or swallows the failure (`[ -f x ] || exit 0`, `|| true`).
  Of 152 public repositories with a PreToolUse hook in `.claude/settings.json` (code search,
  2026-11-07), 250 command handlers named 135 scripts this could read, 106 of those can refuse, and
  59 fire: 26 on `set -e`, 13 on an except that lets the call through, 17 on no handler at all
  (8 Python, 9 Node) and 3 on an explicit exit. Those are scripts that were there; how many named
  scripts were missing, and handed to which program, was not counted then.
* AAK-HOOK-MISSING-BLOCKS-001: the same missing script handed to Python, `uv run` or dash, which
  exit 2 on a missing file, so Claude Code refuses every call the hook runs on (LOW: a broken
  setup the first call shows, not an opening). Reported as AAK-HOOK-FAILOPEN-001, "the call runs",
  until 2026-12-03.
* AAK-PERM-ASK-BYPASS-001: settings that lean on `permissions.ask` while bypass mode stays available
  (`defaultMode: bypassPermissions`, or a documented bypass launch). Reported under
  AAK-HOOK-FAILOPEN-001 through 0.6.36, a title about hooks on a finding about none.
* AAK-AGENT-TRUST-012: an instruction file Claude Code loads (`CLAUDE.md`, `AGENTS.md`, a command
  under `.claude/commands/`) holds a `claude` launch that turns permission checks off. The launch
  line the ask finding reads was found there through 0.6.36 and never reported on its own.
* AAK-AGENT-SUBAGENT-TOOLS-001: a project subagent with `tools: *` or no `tools` line in a project
  whose MCP config connects servers that write. It inherits every one of them.
  AAK-AGENT-COMPOSE-001 reads the capability union of a set of skills; subagents are not skills, so
  the two do not overlap.

One file at a time. What each rule reads, and where it stops, is in the registry's limitations.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator

from agent_audit_kit.models import Finding

from ._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    find_line_number,
    find_line_numbers,
    hook_command,
    in_skip_dir,
    iter_hook_handlers,
    iter_mcp_servers,
    kept_dirs,
    loads_json,
    loads_jsonc,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    walk_tree,
)
from .hook_injection import (
    _ASSIGNMENT,
    _PREFIX_COMMANDS,
    _PUNCTUATION,
    SETTINGS_FILES,
    _hook_sources,
    _shell_words,
    _split_commands,
)
from .skill_composition import _parse_frontmatter

RULE_OPTIONAL = "AAK-POLICY-OPTIONAL-TRUST-001"
RULE_HOOK = "AAK-HOOK-FAILOPEN-001"
RULE_MISSING_BLOCKS = "AAK-HOOK-MISSING-BLOCKS-001"
RULE_SUBAGENT = "AAK-AGENT-SUBAGENT-TOOLS-001"
RULE_ASK = "AAK-PERM-ASK-BYPASS-001"
RULE_LAUNCH = "AAK-AGENT-TRUST-012"

# Read word by word of a snake_case name, so `validate` and `allowed_hosts` are not one of these.
# A name that alone states a check came out clean:
_ASSERT_WORDS = frozenset({"verified", "trusted", "authenticated", "authorized", "authorised", "attested"})
# Common words that say so only beside what was checked (`key_matches_pin`, `signature_valid`):
_WEAK_ASSERT_WORDS = frozenset({"valid", "matches", "matched", "signed", "approved", "permitted", "allowed", "available"})
# The same two grades for a name that states a check failed:
_REFUTE_WORDS = frozenset({"revoked", "tampered", "compromised", "forged", "untrusted", "unverified"})
_WEAK_REFUTE_WORDS = frozenset({"expired", "denied", "blocked"})
_SUBJECT_WORDS = frozenset({
    "key", "pin", "signature", "sig", "cert", "certificate", "token", "hash", "digest", "credential",
    "credentials", "issuer", "audience", "nonce", "caller", "client", "session", "origin",
})
# `require_verified=True` asks for the check, and `allow_expired=False` refuses by default. A
# directive like these is the safe default, not an assertion that a check passed.
_DIRECTIVE_WORDS = frozenset({
    "not", "no", "non", "skip", "without", "require", "requires", "required", "need", "needs", "must",
    "check", "allow", "only", "ignore", "enforce", "strict",
})
_NOT_DEPLOYED = frozenset({
    "test", "tests", "testing", "fixture", "fixtures", "example", "examples", "sample", "samples", "demo", "demos",
})
_TRUST_HINT_RE = re.compile(
    r"verified|trusted|authenticated|authori[sz]ed|attested|revoked|tampered|compromised|forged"
    r"|_valid|valid_|match|signed|approved|permitted|allowed|_available|expired|denied|blocked"
)
_EXIT_NAMES = frozenset({"exit", "quit", "_exit"})


def _tail(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _own_nodes(nodes: list[ast.stmt]) -> Iterator[ast.AST]:
    stack: list[ast.AST] = list(reversed(nodes))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _exit_code(node: ast.AST) -> int | None:
    """The code a `sys.exit(...)` or `raise SystemExit(...)` states, or None if it states none."""
    if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and _tail(node.exc.func) == "SystemExit":
        args = node.exc.args
    elif isinstance(node, ast.Call) and _tail(node.func) in _EXIT_NAMES:
        args = node.args
    else:
        return None
    if not args:
        return 0
    if not isinstance(args[0], ast.Constant):
        return None
    value = args[0].value
    if value is None:
        return 0
    if isinstance(value, str):  # sys.exit("message") prints it and exits 1
        return 1
    return int(value) if isinstance(value, int) else None


# -- AAK-POLICY-OPTIONAL-TRUST-001 ------------------------------------------------------------


def _passing_value(name: str) -> bool | None:
    """The value of a trust parameter that reads as a clean check, or None for any other name."""
    words = set(name.lower().strip("_").split("_"))
    if words & _DIRECTIVE_WORDS:
        return None
    if words & _REFUTE_WORDS or (words & _WEAK_REFUTE_WORDS and words & _SUBJECT_WORDS):
        return False
    if words & _ASSERT_WORDS or (words & _WEAK_ASSERT_WORDS and words & _SUBJECT_WORDS):
        return True
    return None


def _params(func: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[tuple[ast.arg, ast.expr | None]]:
    positional = [*func.args.posonlyargs, *func.args.args]
    defaults = [None] * (len(positional) - len(func.args.defaults)) + list(func.args.defaults)
    yield from zip(positional, defaults)
    yield from zip(func.args.kwonlyargs, func.args.kw_defaults)


_QUOTED_OPTIONAL_BOOL_RE = re.compile(
    r"(?:typing\.)?Optional\s*\[\s*bool\s*\]|bool\s*\|\s*None|None\s*\|\s*bool"
    r"|(?:typing\.)?Union\s*\[\s*(?:bool\s*,\s*None|None\s*,\s*bool)\s*\]"
)


def _optional_bool(node: ast.expr | None) -> bool:
    """Is this annotation an optional bool, in any of its spellings?"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(_QUOTED_OPTIONAL_BOOL_RE.fullmatch(node.value.strip()))
    sides: tuple[ast.expr, ...]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        sides = (node.left, node.right)
    elif isinstance(node, ast.Subscript) and _tail(node.value) == "Optional":
        return isinstance(node.slice, ast.Name) and node.slice.id == "bool"
    elif isinstance(node, ast.Subscript) and _tail(node.value) == "Union" and isinstance(node.slice, ast.Tuple):
        sides = tuple(node.slice.elts)
    else:
        return False
    return (
        any(isinstance(s, ast.Name) and s.id == "bool" for s in sides)
        and any(isinstance(s, ast.Constant) and s.value is None for s in sides)
    )


@dataclass
class _Reads:
    """What one function's own code does with its names, gathered in one pass."""

    refuses_if_false: dict[str, int] = field(default_factory=dict)  # `if x is False:`
    refuses_if_true: dict[str, int] = field(default_factory=dict)  # `if x is True:`
    refuses_if_falsy: dict[str, int] = field(default_factory=dict)  # `if not x:`
    refuses_if_truthy: dict[str, int] = field(default_factory=dict)  # `if x:`
    none_checked: set[str] = field(default_factory=set)
    true_checked: set[str] = field(default_factory=set)
    false_checked: set[str] = field(default_factory=set)
    truth_read: set[str] = field(default_factory=set)
    handed_off: set[str] = field(default_factory=set)


def _stops(block: list[ast.stmt]) -> bool:
    return any(
        isinstance(node, (ast.Raise, ast.Return)) or _exit_code(node) is not None
        for node in _own_nodes(block)
    )


def _read_term(term: ast.expr, line: int, stops: bool, reads: _Reads) -> None:
    """One operand of an `if` test: note the branch when it stops on that value."""
    if isinstance(term, ast.Compare) and isinstance(term.left, ast.Name) and len(term.ops) == 1 \
            and isinstance(term.ops[0], (ast.Is, ast.Eq)) and isinstance(term.comparators[0], ast.Constant):
        value = term.comparators[0].value
        table = reads.refuses_if_false if value is False else reads.refuses_if_true if value is True else None
        if table is not None and stops:
            table.setdefault(term.left.id, line)
    elif isinstance(term, ast.UnaryOp) and isinstance(term.op, ast.Not) and isinstance(term.operand, ast.Name):
        if stops:
            reads.refuses_if_falsy.setdefault(term.operand.id, line)
    elif isinstance(term, ast.Name):
        reads.truth_read.add(term.id)
        if stops:
            reads.refuses_if_truthy.setdefault(term.id, line)


def _read_function(func: ast.FunctionDef | ast.AsyncFunctionDef) -> _Reads:
    reads = _Reads()
    for node in _own_nodes(func.body):
        if isinstance(node, ast.If):
            stops = _stops(node.body)
            stack: list[ast.expr] = [node.test]
            while stack:
                term = stack.pop()
                if isinstance(term, ast.BoolOp):
                    stack.extend(term.values)
                else:
                    _read_term(term, node.lineno, stops, reads)
        elif isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and len(node.ops) == 1 \
                and isinstance(node.comparators[0], ast.Constant):
            value = node.comparators[0].value
            if value is None:
                reads.none_checked.add(node.left.id)
            elif value is True:
                reads.true_checked.add(node.left.id)
            elif value is False:
                reads.false_checked.add(node.left.id)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Name):
            reads.truth_read.add(node.operand.id)
        elif isinstance(node, ast.Call):
            for argument in [*node.args, *(k.value for k in node.keywords)]:
                inner = argument.value if isinstance(argument, ast.Starred) else argument
                if isinstance(inner, ast.Name):
                    reads.handed_off.add(inner.id)
    return reads


def _trust_message(
    func_name: str, arg: ast.arg, default: ast.expr | None, reads: _Reads, passing: bool,
) -> tuple[str, int] | None:
    """Why this parameter passes on no check at all, and where, or None if it does not."""
    name = arg.arg
    exact = reads.refuses_if_false if passing else reads.refuses_if_true
    loose = reads.refuses_if_falsy if passing else reads.refuses_if_truthy
    may_be_none = (isinstance(default, ast.Constant) and default.value is None) or _optional_bool(arg.annotation)
    answered = (
        name in reads.none_checked
        or name in (reads.true_checked if passing else reads.false_checked)
        or name in reads.truth_read
        or name in reads.handed_off
    )
    if may_be_none and name in exact and not answered:
        return (
            f"{func_name}() refuses only on `{name} is {not passing}`, so None passes: "
            f"a caller that never ran the check reads as one that ran it and passed",
            exact[name],
        )
    if isinstance(default, ast.Constant) and default.value is passing:
        line = exact.get(name) or loose.get(name)
        if line:
            return (
                f"{func_name}({name}={passing}) refuses when told the check failed, and the default says "
                f"it passed: a caller that leaves it out skips the check",
                line,
            )
    return None


def _trust_findings(tree: ast.Module, rel: str) -> list[Finding]:
    out: list[Finding] = []
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [(a, d, p) for a, d in _params(func) if (p := _passing_value(a.arg)) is not None]
        if not params:
            continue
        reads = _read_function(func)
        for arg, default, passing in params:
            message = _trust_message(func.name, arg, default, reads, passing)
            if message:
                out.append(make_finding(RULE_OPTIONAL, rel, message[0], message[1]))
    return out


def _is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    return (
        any(p in _NOT_DEPLOYED for p in parts[:-1])
        or name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"
    )


def _python_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(project_root).as_posix()
            if _is_test_path(rel):
                continue
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
            except OSError:
                continue
            if not _TRUST_HINT_RE.search(text):
                continue
            try:
                tree = parse_python(text, path)
            except (SyntaxError, ValueError):
                continue
            with refusing_overflow(path):
                found = walk_tree(_trust_findings, tree, rel)
                scanned.add(rel)
                findings.extend(found)
    return findings


# -- AAK-HOOK-FAILOPEN-001: the script a hook runs ---------------------------------------------

_SCRIPT_KINDS = {
    ".py": "python", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node",
}
_ROOT_VAR_RE = re.compile(r"\$\{?(CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|CLAUDE_SKILL_DIR)\}?/*")
# A script that can block at all: one with nothing to enforce is a logger, and a logger that
# crashes opens nothing.
_EXITS_TWO_RE = re.compile(r"\bexit\s+2\b|\b_?exit\(\s*2\s*\)|SystemExit\(\s*2\s*\)|exitCode\s*=\s*2|\breturn\s+2\b")
_DECIDES_RE = re.compile(r"permissionDecision|[\"']decision[\"']")
_REFUSAL_WORD_RE = re.compile(r"[\"'](?:deny|block|ask)[\"']")


def _is_gate(text: str) -> bool:
    return bool(_EXITS_TWO_RE.search(text) or (_DECIDES_RE.search(text) and _REFUSAL_WORD_RE.search(text)))


_SWALLOW_RE = re.compile(r"(?:\|\||;)\s*(?:true|:|exit\s+0)\s*$")
_EXIT_TWO_RE = re.compile(r"\bexit\s+2\b")
_HARMLESS_CALLS = frozenset({
    "compile", "Path", "frozenset", "set", "dict", "list", "tuple", "getLogger", "getenv", "get", "join", "dirname",
    "abspath", "basename", "expanduser", "resolve", "print", "write", "flush", "insert", "append",
    "getcwd", "str", "int", "bool", "len", "repr", "sorted", "dumps",
})


def _usage_path(lines: list[str], number: int) -> bool:
    """Does this exit follow a usage message? A script that is also a command line tool has one."""
    return any("usage" in line.lower() for line in lines[max(0, number - 3):number])


def _harmless(value: ast.expr | None) -> bool:
    if value is None:
        return True
    for node in ast.walk(value):
        if isinstance(node, ast.Subscript):
            return False
        if isinstance(node, ast.Call) and _tail(node.func) not in _HARMLESS_CALLS and _exit_code(node) is None:
            return False
    return True


def _blocks_action(nodes: list[ast.stmt], helpers: frozenset[str] = frozenset()) -> bool:
    """Does this path exit 2, return 2, say deny, or call a helper that does?"""
    for node in _own_nodes(nodes):
        if _exit_code(node) == 2:
            return True
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) and node.value.value == 2:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.lower() in ("deny", "block"):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in helpers:
            return True
    return False


def _closing_try(stmt: ast.Try, helpers: frozenset[str]) -> bool:
    for handler in stmt.handlers:
        caught = handler.type
        names = {_tail(e) for e in (caught.elts if isinstance(caught, ast.Tuple) else [caught])} if caught else set()
        if (caught is None or names & {"Exception", "BaseException"}) and _blocks_action(handler.body, helpers):
            return True
    return False


def _called_entry(stmt: ast.stmt) -> tuple[str, bool] | None:
    """The function of this module a statement runs, and whether its result is the exit code."""
    call = stmt.value if isinstance(stmt, ast.Expr) else stmt.exc if isinstance(stmt, ast.Raise) else None
    exits = False
    if isinstance(call, ast.Call) and _tail(call.func) in (_EXIT_NAMES | {"SystemExit"}) and call.args:
        call, exits = call.args[0], True
    if isinstance(call, ast.Call) and _tail(call.func) == "run" and call.args:  # asyncio.run(main())
        call = call.args[0]
    if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
        return call.func.id, exits
    return None


def _first_open(
    stmts: list[ast.stmt], functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    helpers: frozenset[str], entered: set[str],
) -> ast.stmt | None:
    """The first statement on the way in that can raise with no closing handler around it."""
    for stmt in stmts:
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                             ast.Pass, ast.Global, ast.Nonlocal)):
            continue
        if isinstance(stmt, ast.Try) and _closing_try(stmt, helpers):
            continue
        entry = _called_entry(stmt)
        if entry and entry[0] in functions:
            if entry[0] not in entered:
                entered.add(entry[0])
                inner = _first_open(functions[entry[0]].body, functions, helpers, entered)
                if inner is not None:
                    return inner
            continue
        if isinstance(stmt, ast.If) and _harmless(stmt.test):
            inner = _first_open([*stmt.body, *stmt.orelse], functions, helpers, entered)
            if inner is not None:
                return inner
            continue
        if isinstance(stmt, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)) and _harmless(stmt.value):
            continue
        if _exit_code(stmt) is not None:
            continue
        return stmt
    return None


def _python_open(tree: ast.Module, lines: list[str]) -> tuple[str, int] | None:
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Call, ast.Raise)):
            continue
        code = _exit_code(node)
        if code is not None and code not in (0, 2) and not _usage_path(lines, node.lineno):
            return f"it exits {code} on a path of its own, and only exit 2 blocks", node.lineno
    functions = {
        f.name: f for f in tree.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    helpers = frozenset(name for name, func in functions.items() if _blocks_action(func.body))
    result = next(_entry_results(tree, functions), None)
    if result is not None:
        return f"its entry point returns {result[0]} as the exit code, and only exit 2 blocks", result[1]
    opened = _first_open(tree.body, functions, helpers, set())
    if isinstance(opened, ast.Try):
        return "this except lets the call through on an error, and only exit 2 blocks", opened.lineno
    if opened is not None:
        return "an uncaught exception here exits 1, and only exit 2 blocks", opened.lineno
    return None


def _entry_results(
    tree: ast.Module, functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> Iterator[tuple[int, int]]:
    """`return 1` in a function whose result `sys.exit(main())` turns into the exit code."""
    done: set[str] = set()
    for stmt in _own_nodes(tree.body):
        if not isinstance(stmt, ast.stmt):
            continue
        entry = _called_entry(stmt)
        if not entry or not entry[1] or entry[0] not in functions or entry[0] in done:
            continue
        done.add(entry[0])
        for node in _own_nodes(functions[entry[0]].body):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, int) and node.value.value not in (0, 2):
                yield int(node.value.value), node.lineno


_SH_EXIT_RE = re.compile(r"(?:^|[\s;&|({'\"])exit[ \t]+(\d+)\b")
_SH_ERREXIT_RE = re.compile(r"set[ \t]+(?:-[a-zA-Z]*e[a-zA-Z]*|-o[ \t]+errexit)\b")
_SH_SHEBANG_E_RE = re.compile(r"#![^\n]*[ \t]-[a-zA-Z]*e[a-zA-Z]*\b")
_SH_FUNC_RE = re.compile(r"(?:function[ \t]+)?([\w-]+)[ \t]*(?:\(\))?[ \t]*\{")


def _shell_open(text: str) -> tuple[str, int] | None:
    errexit = 0
    trapped_words: set[str] = set()
    trap_closes = False
    closing_functions: set[str] = set()
    function = ""
    lines = text.splitlines()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if number == 1 and _SH_SHEBANG_E_RE.match(line):
            errexit = 1
        if not line or line.startswith("#"):
            continue
        for match in _SH_EXIT_RE.finditer(line):
            if int(match.group(1)) not in (0, 2) and not _usage_path(lines, number):
                return f"it runs `exit {match.group(1)}`, and only exit 2 blocks", number
        if line.startswith("set +e"):
            errexit = 0
        elif _SH_ERREXIT_RE.match(line):
            errexit = errexit or number
        elif line.startswith("trap ") and re.search(r"\b(?:ERR|EXIT)\b", line):
            trapped_words.update(re.findall(r"[\w-]+", line))
            trap_closes = trap_closes or bool(_EXIT_TWO_RE.search(line))
        func_open = _SH_FUNC_RE.match(line)
        if func_open and "=" not in line and not line.startswith(("if ", "for ", "while ")):
            function = func_open.group(1)
        if function and _EXIT_TWO_RE.search(line):
            closing_functions.add(function)
        if line == "}":
            function = ""
    if errexit and not trap_closes and not trapped_words & closing_functions:
        return "`set -e` exits with the failing command's code, and only exit 2 blocks", errexit
    return None


_JS_TOKEN_RE = re.compile(
    r"\bcatch\b|uncaughtException|[{};]|process\.exit\(\s*(\d*)\s*\)|process\.exitCode\s*=\s*(\d+)"
    r"|[\"'](?:deny|block)[\"']|\b(?:function\s+|const\s+|let\s+|var\s+)([A-Za-z_$][\w$]*)|\b([A-Za-z_$][\w$]*)\("
)


@dataclass
class _NodeState:
    """One pass over a script's tokens: braces, the names they belong to, and the catch blocks."""

    depth: int = 0
    in_handler: int | None = None
    handler_pending: bool = False
    named: list[tuple[str, int]] = field(default_factory=list)
    name_pending: str = ""
    closed: bool = False
    blocking: set[str] = field(default_factory=set)
    called_in_handler: set[str] = field(default_factory=set)

    def in_catch(self) -> bool:
        return self.in_handler is not None or self.handler_pending

    def brace(self, opening: bool) -> None:
        if opening:
            if self.handler_pending and self.in_handler is None:
                self.in_handler = self.depth
                self.handler_pending = False
            if self.name_pending:
                self.named.append((self.name_pending, self.depth))
                self.name_pending = ""
            self.depth += 1
            return
        self.depth -= 1
        if self.in_handler == self.depth:
            self.in_handler = None
        if self.named and self.named[-1][1] == self.depth:
            self.named.pop()

    def exits_two(self) -> None:
        self.closed = self.closed or self.in_catch()
        self.blocking.update(name for name, _ in self.named)
        if self.name_pending:
            self.blocking.add(self.name_pending)


def _node_open(text: str) -> tuple[str, int] | None:
    """Read for tokens, not parsed: a brace or an exit in a comment or a string counts."""
    state = _NodeState()
    lines = text.splitlines()
    number, counted_to = 1, 0
    for match in _JS_TOKEN_RE.finditer(text):
        token = match.group(0)
        if token in ("catch", "uncaughtException"):
            state.handler_pending = True
        elif token in ("{", "}"):
            state.brace(token == "{")
        elif token == ";":
            state.name_pending = ""
        elif match.group(3):
            state.name_pending = match.group(3)
        elif match.group(4):
            if state.in_catch():
                state.called_in_handler.add(match.group(4))
        elif token[0] in "\"'":
            state.closed = state.closed or state.in_catch()
        else:
            code = int(match.group(1) or match.group(2) or 0)
            number += text.count("\n", counted_to, match.start())
            counted_to = match.start()
            if code not in (0, 2) and not _usage_path(lines, number):
                return f"it runs `{token}`, and only exit 2 blocks", number
            if code == 2:
                state.exits_two()
    if state.closed or state.called_in_handler & state.blocking:
        return None
    return "an uncaught exception or rejection exits 1, and no catch here exits 2", 1


# -- AAK-HOOK-FAILOPEN-001: the handlers ----------------------------------------------------------


@dataclass
class _Resolved:
    """What each (source, word) of a hook command came to, kept across handlers: thousands of
    handlers may name one script, and each resolve costs several system calls."""

    present: dict[tuple[str, str], Path | None] = field(default_factory=dict)
    absent: dict[tuple[str, str], tuple[str, str] | None] = field(default_factory=dict)
    # Where a word points, for the missing-script reading, and what a command line comes to
    # when its script is missing, by (source, word) and (source, script, how it runs).
    places: dict[tuple[str, str], Path | None] = field(default_factory=dict)
    outcomes: dict[tuple[str, str, str], tuple[str, _World] | None] = field(default_factory=dict)


def _hook_script(
    project_root: Path, rel_source: str, command: str, resolved: _Resolved,
) -> tuple[Path | None, tuple[str, str] | None]:
    """The script file inside the project that a hook's command line runs, or, when the first
    script the line names is nowhere in the project, that script as (path below the root, word
    as written); see `_absent_script` for which words are judged absent.
    """
    words = _shell_words(command)
    first = not _CHANGES_DIRECTORY.intersection(words)
    absent: tuple[str, str] | None = None
    for word in words:
        var = _ROOT_VAR_RE.match(word)
        tail = word[var.end():] if var else word
        if Path(tail).suffix.lower() not in _SCRIPT_KINDS:
            continue
        judged, first = first, False
        if tail.startswith(("/", "~", "$")):
            continue
        key = (rel_source, word)
        name = var.group(1) if var else ""
        if key not in resolved.present:
            resolved.present[key] = _inside_project(project_root, rel_source, name, tail)
        if resolved.present[key] is not None:
            return resolved.present[key], None
        if judged:
            if key not in resolved.absent:
                resolved.absent[key] = _absent_script(project_root, rel_source, name, tail)
            absent = resolved.absent[key]
    return None, absent


# A command that changes directory first runs its script from somewhere this cannot place.
_CHANGES_DIRECTORY = frozenset({"cd", "pushd"})
# Text that is no literal path: a URL, a Windows path (`C:\h\g.py` reaches here as `C:hg.py`
# once the shell reading drops its backslashes), a glob, a variable, a substitution.
_NOT_A_PATH_RE = re.compile(r"://|^[A-Za-z]:|[\\$*?\[{`\s]")


def _judged_path(project_root: Path, rel_source: str, var: str, tail: str) -> Path | None:
    """Where a path a hook names points, when the scan sees what Claude Code will run; else None.

    Judged only in the two settings files, as a relative path or one under `$CLAUDE_PROJECT_DIR`
    (hooks run in the project directory), and in a plugin's `hooks/hooks.json` or a skill's
    frontmatter, as a path under that plugin's or skill's own root variable. A relative path there
    runs in whatever project the plugin is installed into, so it is not judged; nor is a path
    outside the project (`../x.sh`), a word that is no literal path, or a path under a directory
    the scan skips (`node_modules/`, `dist/`), which is installed or built later.
    """
    if tail.startswith(("-", "/", "~", "$")) or _NOT_A_PATH_RE.search(tail):
        return None
    source = Path(rel_source)
    if source.as_posix() in SETTINGS_FILES:
        base = project_root if var in ("", "CLAUDE_PROJECT_DIR") else None
    elif var == "CLAUDE_PLUGIN_ROOT" and source.name == "hooks.json":
        base = project_root / source.parent.parent
    elif var == "CLAUDE_SKILL_DIR" and source.name == "SKILL.md":
        base = project_root / source.parent
    else:
        base = None
    if base is None:
        return None
    try:
        candidate = (base / tail).resolve()
        if not candidate.is_relative_to(project_root) or in_skip_dir(candidate, project_root):
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    return candidate


def _absent_script(project_root: Path, rel_source: str, var: str, tail: str) -> tuple[str, str] | None:
    """The script a hook names, as (path below the root, word), when nothing is there; else None.
    Which paths are judged at all is `_judged_path`'s."""
    candidate = _judged_path(project_root, rel_source, var, tail)
    try:
        if candidate is None or candidate.exists():
            return None
    except (OSError, ValueError):
        return None
    return candidate.relative_to(project_root).as_posix(), tail


def _inside_project(project_root: Path, rel_source: str, var: str, tail: str) -> Path | None:
    source = Path(rel_source)
    base = {
        "CLAUDE_PLUGIN_ROOT": project_root / source.parent.parent,
        "CLAUDE_SKILL_DIR": project_root / source.parent,
    }.get(var, project_root)
    try:
        candidate = (base / tail).resolve()
        return candidate if candidate.is_relative_to(project_root) and candidate.is_file() else None
    except (OSError, ValueError, RuntimeError):
        return None


def _script_verdict(path: Path, text: str) -> tuple[str, int] | None:
    kind = _SCRIPT_KINDS[path.suffix.lower()]
    if kind == "shell":
        return _shell_open(text)
    if kind == "node":
        return _node_open(text)
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    with refusing_overflow(path):
        return walk_tree(_python_open, tree, text.splitlines())


def _read_script(script: Path, scanned: set[str], rel: str) -> tuple[bool, tuple[str, int] | None]:
    """Whether the script is a gate, and its verdict: why it fails open, or None if it does not."""
    try:
        text = read_text_capped(script, SOURCE_MAX_BYTES, errors="replace")
    except OSError:
        return False, None
    scanned.add(rel)
    return (True, _script_verdict(script, text)) if _is_gate(text) else (False, None)


def _swallowed_findings(rel_source: str, raw: str, commands: list[str]) -> list[Finding]:
    lines = find_line_numbers(raw, [c[:60] for c in commands])
    return [
        make_finding(
            RULE_HOOK, rel_source,
            f"PreToolUse hook `{c[:120]}` ends by swallowing the script's exit code, so any failure "
            f"reads as success and exit 2 never reaches Claude Code",
            lines.get(c[:60]),
        )
        for c in commands
    ]


def _hook_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    root = project_root.resolve()
    out: list[Finding] = []
    verdicts: dict[Path, tuple[bool, tuple[str, int] | None]] = {}
    resolved = _Resolved()
    reported: set[str] = set()
    for rel_source, raw, hooks in _hook_sources(project_root, False, scanned):
        swallowed: dict[str, None] = {}
        absent: dict[tuple[str, str], tuple[str, str]] = {}
        matchers = _matchers(hooks)
        for event, handler in iter_hook_handlers(hooks) if hooks else ():
            command = hook_command(handler) if event == "PreToolUse" else ""
            script, missing = _hook_script(root, rel_source, command, resolved) if command else (None, None)
            if script is None:
                if missing is not None and not _closed_by_handler(handler, command):
                    _note_missing(absent, _Missing(root, rel_source, *missing, resolved), handler, command,
                                  matchers.get(id(handler), ""))
                continue
            rel = script.relative_to(root).as_posix()
            if script not in verdicts:
                verdicts[script] = _read_script(script, scanned, rel)
            is_gate, verdict = verdicts[script]
            if not is_gate:
                continue
            if _SWALLOW_RE.search(command):
                swallowed[command] = None
            elif not _closed_by_handler(handler, command) and verdict and rel not in reported:
                reported.add(rel)
                out.append(make_finding(
                    RULE_HOOK, rel,
                    f"PreToolUse hook from {rel_source} fails open: {verdict[0]}; "
                    f"any other failure lets the tool call go ahead",
                    verdict[1],
                ))
        out.extend(_swallowed_findings(rel_source, raw, list(swallowed)))
        out.extend(_absent_findings(rel_source, raw, absent))
    return out


def _absent_findings(rel_source: str, raw: str, absent: dict[tuple[str, str], tuple[str, str]]) -> list[Finding]:
    """One finding per (rule, script) the source names that is not there, each placed on the line
    of the word that named it, all found in one pass."""
    lines = find_line_numbers(raw, [word for word, _ in absent.values()])
    return [
        make_finding(rule, rel_source, evidence, lines.get(word))
        for (rule, _), (word, evidence) in absent.items()
    ]


# -- AAK-HOOK-FAILOPEN-001 and AAK-HOOK-MISSING-BLOCKS-001: what a missing script does ----------
#
# A hook that cannot start is a non-blocking error (hooks reference, "Exit code output": "fails
# in some other way, such as failing to start"), unless its failure blocks the action, which
# `"onFailure": "block"` does from Claude Code v2.1.295 and `|| exit 2` does on any version
# (`_closed_by_handler`). But a missing script is not always a hook that cannot start: the
# program handed the path starts, and its own exit code is the verdict. Measured 2026-12-03
# under `/bin/sh -c`, which is how Claude Code runs a shell-form hook on macOS and Linux:
# CPython 3.9 to 3.15 print "can't open file" and exit 2, and `uv run` exits 2 ("Failed to
# spawn"), as does dash; node 22, bun 1.3, deno 2.9 and tsx exit 1; bash, zsh and ksh exit 127
# (bash -e: 1), and so does the shell told to run a path that is not there. Exit 2 from a
# PreToolUse hook "Blocks the tool call" ("Exit code 2 behavior per event"); the reference reads
# exit 2 with "No such file" or "can't open" on stderr as a missing script only on Stop,
# SubagentStop, TaskCompleted, TeammateIdle and a plugin's UserPromptSubmit, not on PreToolUse.
# `sh` is whichever shell the system installs there: bash on macOS (127), dash on Debian and
# Ubuntu (2).

_ANY = -1  # an exit status this does not know
_NONZERO = -2  # one it does not know, except that it is not 0
_MAX_WORLDS = 16  # ways a command line can go before it counts as unread
_MAX_DEPTH = 8  # `{ }`, `( )` and `if` inside one another
_PYTHON_RE = re.compile(r"python(?:3(?:\.\d+)?)?")
# Per program family: (exit code on a missing script, options that take a value, options after
# which no script follows). Any other option is read as a flag.
_FAMILIES: dict[str, tuple[int, frozenset[str], frozenset[str]]] = {
    "python": (2, frozenset({"-W", "-X", "--check-hash-based-pycs"}), frozenset({"-c", "-m", "-"})),
    "uv run": (2, frozenset({
        "--with", "--with-editable", "--with-requirements", "--python", "-p", "--project", "--directory",
        "--env-file", "--group", "--extra", "--package", "--index", "--default-index", "--config-file",
    }), frozenset({"-m", "--module", "-"})),
    "node": (1, frozenset({
        "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
        "--cwd", "--preload", "--config", "--tsconfig",
    }), frozenset({"-e", "--eval", "-p", "--print", "-", "--test", "--run"})),
    "shell": (127, frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}), frozenset({"-c", "-s", "-"})),
}
_NODE_LIKE = frozenset({"node", "bun", "deno", "tsx"})
_SHELL_CODES = {"bash": 127, "zsh": 127, "ksh": 127, "sh": 127, "dash": 2}
_TIMEOUT_VALUES = frozenset({"-s", "--signal", "-k", "--kill-after"})
_STATUS_BUILTINS = {"true": 0, ":": 0, "false": 1, "echo": 0, "printf": 0}
_FILE_TESTS = frozenset({"-e", "-f", "-r", "-s", "-x"})  # each false on a path that is not there
_OPERATORS = ("&&", "||", ";;", ";", "\n", "|", "&", "(", ")")
_LIST_ENDS = frozenset({"then", "elif", "else", "fi", "}"})
_LEADING_WORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "{"})
_UNREAD_WORDS = frozenset({
    "while", "until", "for", "case", "select", "function", "do", "done", "esac", "[[", "((",
}) | _LIST_ENDS


class _Unread(Exception):
    """A command line in a shape the missing-script reading does not follow."""


@dataclass(frozen=True)
class _World:
    """One way a command line can go when its script is missing."""

    status: int = 0
    done: bool = False  # an `exit` or `exec` ended the shell
    ran: str = ""  # the program that failed on the missing script, if one ran
    test: str = ""  # the last file test on the missing script
    by: str = ""  # the command that set the status; "" when the program that failed on the script did


@dataclass
class _Missing:
    """A script a hook names that is not there, and how to tell a word that names it."""

    root: Path
    rel_source: str
    rel: str
    word: str
    resolved: _Resolved

    def place(self, word: str) -> Path | None:
        key = (self.rel_source, word)
        if key not in self.resolved.places:
            var = _ROOT_VAR_RE.match(word)
            tail = word[var.end():] if var else word
            self.resolved.places[key] = _judged_path(self.root, self.rel_source, var.group(1) if var else "", tail)
        return self.resolved.places[key]

    def names_it(self, word: str) -> bool:
        if word == self.word:
            return True
        if not word.lower().endswith(Path(self.word).suffix.lower()):
            return False  # no path to the script ends any other way, and most words are no path
        place = self.place(word)
        return place is not None and place.relative_to(self.root).as_posix() == self.rel


def _tokens(words: list[str]) -> list[tuple[str, str]]:
    """(kind, text) per token: a word, a list separator, an operator, or a redirection."""
    out: list[tuple[str, str]] = []
    for word in words:
        if not word or not set(word) <= _PUNCTUATION:
            out.append(("word", word))
        elif "<" in word or ">" in word:
            if "<<" in word or set(word) & set(";|()\n"):
                raise _Unread  # a here-document, or an operator run into a redirection
            out.append(("redir", word))
        else:
            at = 0
            while at < len(word):
                op = next(o for o in _OPERATORS if word.startswith(o, at))
                if op in (";;", "&"):
                    raise _Unread  # a case arm, or a job in the background
                out.append(("sep" if op in (";", "\n") else "op", op))
                at += len(op)
    return out


class _Parser:
    """A command line as lists of `&&`/`||` chains of pipelines, with `!`, `{ }`, `( )` and
    `if`/`elif`/`else`. Anything else (a loop, `case`, a function, `[[`, a background job, a
    here-document) raises `_Unread`. One pass, nesting capped at `_MAX_DEPTH`."""

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.at = 0
        self.depth = 0

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def take(self, kind: str, text: str) -> bool:
        if self.peek() == (kind, text):
            self.at += 1
            return True
        return False

    def skip_seps(self) -> None:
        while (token := self.peek()) is not None and token[0] == "sep":
            self.at += 1

    def ends(self, ends: frozenset[str]) -> bool:
        token = self.peek()
        return token is None or token[1] in ends and token[0] != "sep"

    def body(self, ends: frozenset[str]) -> list[Any]:
        items: list[Any] = []
        self.skip_seps()
        while not self.ends(ends):
            items.append(self.chain())
            token = self.peek()
            if token is not None and token[0] == "sep":
                self.skip_seps()
            elif not self.ends(ends):
                raise _Unread
        if not items:
            raise _Unread
        return items

    def chain(self) -> list[tuple[str, Any]]:
        items: list[tuple[str, Any]] = [("", self.pipeline())]
        while (token := self.peek()) is not None and token in (("op", "&&"), ("op", "||")):
            self.at += 1
            self.skip_seps()
            items.append((token[1], self.pipeline()))
        return items

    def pipeline(self) -> tuple[bool, list[Any]]:
        negated = self.take("word", "!")
        commands = [self.command()]
        while self.take("op", "|"):
            self.skip_seps()
            commands.append(self.command())
        return negated, commands

    def command(self) -> Any:
        token = self.peek()
        if token is None or token[0] in ("op", "sep") and token != ("op", "("):
            raise _Unread
        if token in (("word", "{"), ("op", "("), ("word", "if")):
            self.depth += 1
            if self.depth > _MAX_DEPTH:
                raise _Unread
            node = self.compound(token[1])
            self.depth -= 1
            self.redirections()
            return node
        if token[0] == "word" and token[1] in _UNREAD_WORDS:
            raise _Unread
        return self.simple()

    def compound(self, opener: str) -> Any:
        self.at += 1
        node: tuple[Any, ...]
        if opener == "{":
            node = ("group", self.body(frozenset({"}"})))
            closed = self.take("word", "}")
        elif opener == "(":
            node = ("sub", self.body(frozenset({")"})))
            closed = self.take("op", ")")
        else:
            branches: list[tuple[list[Any], list[Any]]] = []
            while True:
                test = self.body(frozenset({"then"}))
                if not self.take("word", "then"):
                    raise _Unread
                branches.append((test, self.body(frozenset({"elif", "else", "fi"}))))
                if not self.take("word", "elif"):
                    break
            otherwise = self.body(frozenset({"fi"})) if self.take("word", "else") else None
            node, closed = ("if", branches, otherwise), self.take("word", "fi")
        if not closed:
            raise _Unread
        return node

    def redirection(self) -> bool:
        """Take one redirection and its target, with the file descriptor's number before it."""
        token = self.peek()
        after = self.tokens[self.at + 1] if self.at + 1 < len(self.tokens) else None
        numbered = token is not None and token[0] == "word" and token[1].isdigit() and after is not None \
            and after[0] == "redir"
        if token is None or not (numbered or token[0] == "redir"):
            return False
        self.at += 2 if numbered else 1
        if (target := self.peek()) is None or target[0] != "word":
            raise _Unread
        self.at += 1
        return True

    def redirections(self) -> None:
        while self.redirection():
            pass

    def simple(self) -> tuple[str, list[str]]:
        words: list[str] = []
        while (token := self.peek()) is not None and token[0] in ("word", "redir"):
            if not self.redirection():
                words.append(token[1])
                self.at += 1
        return "simple", words


def _basename(word: str) -> str:
    """A program's name: `C:\\Program Files\\Git\\bin\\bash.exe` is bash, `/usr/bin/python3` python3."""
    name = re.split(r"[\\/]", word)[-1]
    return name[:-4] if name.lower().endswith(".exe") else name


def _operand(args: list[str], values: frozenset[str], stops: frozenset[str]) -> int | None:
    """Index of the first word after a program's options, or None when an option says the
    program reads no script (`python3 -c`, `bash -s`, `node -e`)."""
    at = 0
    while at < len(args):
        word = args[at]
        if word == "--":
            return at + 1 if at + 1 < len(args) else None
        if word in stops:
            return None
        if len(word) < 2 or word[0] not in "-+":
            return at
        at += 1
        if word.startswith("--"):
            at += "=" not in word and word in values
            continue
        for index, letter in enumerate(word[1:], 1):
            if word[0] + letter in stops:
                return None
            if word[0] + letter in values:
                at += index == len(word) - 1  # a value not joined to its letter is the next word
                break
    return None


def _program(words: list[str]) -> tuple[str, int, int] | None:
    """(name, exit code on a missing script, index of its operand) for a command that hands its
    first operand to a program measured above; None for any other command."""
    name = _basename(words[0]) if words else ""
    args, offset = words[1:], 1
    if name == "npx" or (name in ("uv", "bun", "deno") and args[:1] == ["run"]):
        if name == "npx":
            found = _operand(args, frozenset({"-p", "--package"}), frozenset({"-c", "--call"}))
            if found is None or _basename(args[found]) != "tsx":
                return None
            inner = _program(args[found:])
            return None if inner is None else ("npx tsx", inner[1], inner[2] + offset + found)
        args, offset = args[1:], 2
        name = "uv run" if name == "uv" else name
    if name == "uv run":
        found = _operand(args, *_FAMILIES[name][1:])
        if found is not None and _PYTHON_RE.fullmatch(_basename(args[found])):
            inner = _program(args[found:])
            return None if inner is None else (inner[0], inner[1], inner[2] + offset + found)
        return None if found is None else (name, 2, found + offset)
    family = "python" if _PYTHON_RE.fullmatch(name) else "node" if name in _NODE_LIKE else (
        "shell" if name in _SHELL_CODES else "")
    if not family:
        return None
    found = _operand(args, *_FAMILIES[family][1:])
    code = _SHELL_CODES.get(name, _FAMILIES[family][0])
    return None if found is None else (name, code, found + offset)


def _strip_prefixes(words: list[str]) -> tuple[list[str], bool]:
    """The command with leading assignments and the programs that run the rest (`env`, `timeout
    5`, `exec`) taken off, and whether `exec` replaces the shell with it."""
    at, replaces = 0, False
    while at < len(words):
        word = words[at]
        name = _basename(word)
        if _ASSIGNMENT.match(word):
            at += 1
        elif name in _PREFIX_COMMANDS or name == "timeout":
            replaces = replaces or name == "exec"
            values = _TIMEOUT_VALUES if name == "timeout" else _PREFIX_COMMANDS[name]
            at += 1
            while at < len(words) and words[at].startswith("-"):
                at += 2 if words[at] in values else 1
            at += name == "timeout"  # its duration
        else:
            break
    return words[at:], replaces


def _test_status(words: list[str], missing: _Missing) -> tuple[int, bool]:
    """A `[ -f x ]` or `test -f x`: its status, and whether it tests the missing script."""
    inner = words[1:-1] if words[0] == "[" and words[-1] == "]" else words[1:] if words[0] == "test" else []
    negated = inner[:1] == ["!"]
    inner = inner[negated:]
    if len(inner) != 2 or inner[0] not in _FILE_TESTS:
        return _ANY, False
    flag, word = inner
    if missing.names_it(word):
        return (0 if negated else 1), True
    place = missing.place(word)
    if place is None or flag not in ("-e", "-f"):
        return _ANY, False
    try:
        holds = place.is_file() if flag == "-f" else place.exists()
    except OSError:
        return _ANY, False
    return (0 if holds != negated else 1), False


def _simple_world(words: list[str], world: _World, missing: _Missing, text: str) -> _World:
    """The world after one simple command runs in it."""
    words, replaces = _strip_prefixes(words)
    if not words:
        return replace(world, status=0, done=replaces, by=text)
    if words[0] == "exit":
        code = words[1] if len(words) > 1 else "$?"
        if code in ("$?", "${?}"):
            return replace(world, done=True)
        return replace(world, status=int(code) % 256 if code.isdigit() else _ANY, done=True, by=text)
    if words[0] in _STATUS_BUILTINS:
        return replace(world, status=_STATUS_BUILTINS[words[0]], done=replaces, by=text)
    if words[0] in ("[", "test"):
        status, on_script = _test_status(words, missing)
        return replace(world, status=status, done=replaces, by=text, test=text if on_script else world.test)
    if missing.names_it(words[0]):
        return replace(world, status=127, done=replaces, ran="the path", by="")
    program = _program(words)
    if program is not None and missing.names_it(words[program[2]]):
        return replace(world, status=program[1], done=replaces, ran=program[0], by="")
    return replace(world, status=_ANY, done=replaces, by=text)


def _settled(worlds: list[_World]) -> list[_World]:
    out = list(dict.fromkeys(worlds))
    if len(out) > _MAX_WORLDS:
        raise _Unread
    return out


def _run_body(body: list[Any], worlds: list[_World], missing: _Missing) -> list[_World]:
    for index, chain in enumerate(body):
        worlds = _run_chain(chain, worlds, missing, "; " if index else "")
    return worlds


def _run_chain(chain: list[tuple[str, Any]], worlds: list[_World], missing: _Missing, lead: str) -> list[_World]:
    for op, pipeline in chain:
        go: list[_World] = []
        stay: list[_World] = []
        for world in worlds:
            if world.done or not op:
                (stay if world.done else go).append(world)
            elif world.status == _ANY:  # either way: `&&` passes on 0, `||` on anything else
                go.append(world)
                stay.append(replace(world, status=_NONZERO if op == "&&" else 0))
            else:
                (go if (world.status == 0) == (op == "&&") else stay).append(world)
        worlds = _settled(stay + _run_pipeline(pipeline, go, missing, f"{op} " if op else lead))
    return worlds


def _run_pipeline(pipeline: tuple[bool, list[Any]], worlds: list[_World], missing: _Missing, lead: str) -> list[_World]:
    negated, commands = pipeline
    if not worlds:
        return []
    if len(commands) == 1:
        worlds = _run_command(commands[0], worlds, missing, lead)
    else:  # each part runs in a subshell, and the last one's status is the pipeline's. What `$?`
        # holds in that subshell differs (a bare `exit` there exits 0 under bash, the status before
        # the pipeline under dash), so the last part starts from a status this does not know.
        entering = [replace(w, status=_ANY) for w in worlds]
        worlds = [replace(w, done=False) for w in _run_command(commands[-1], entering, missing, lead + "... | ")]
    if negated:
        flip = {0: 1, _ANY: _ANY}
        worlds = [w if w.done else replace(w, status=flip.get(w.status, 0), by=f"{lead}!".strip()) for w in worlds]
    return worlds


def _run_command(node: Any, worlds: list[_World], missing: _Missing, lead: str) -> list[_World]:
    if node[0] == "simple":
        text = (lead + " ".join(node[1]))[:100].strip()
        return _settled([_simple_world(node[1], w, missing, text) for w in worlds])
    if node[0] == "group":
        return _run_body(node[1], worlds, missing)
    if node[0] == "sub":
        return _settled([replace(w, done=False) for w in _run_body(node[1], worlds, missing)])
    out: list[_World] = []
    for test, body in node[1]:
        tested = _run_body(test, worlds, missing)
        out.extend(w for w in tested if w.done)
        taken = [w for w in tested if not w.done and w.status in (0, _ANY)]
        out.extend(_run_body(body, taken, missing))
        worlds = [w if w.status != _ANY else replace(w, status=_NONZERO)
                  for w in tested if not w.done and w.status != 0]
    out.extend(_run_body(node[2], worlds, missing) if node[2] else
               [replace(w, status=0, by=f"{lead}if ... fi".strip()) for w in worlds])
    return _settled(out)


def _outcome(missing: _Missing, handler: dict[str, Any], command: str) -> tuple[str, _World] | None:
    """What the hook does when its script is missing: ("blocks", world) when every way through
    exits 2 because the program handed the script does; ("runs", world) when no way through exits
    2 and one of them runs the script or tests for it; ("unreached", world) when every way through
    exits before either, so the script's absence changes nothing (`[ -f marker ] || exit 0`, the
    marker missing: a skip that belongs to another path is not this script's); None when the
    command line is not read, a status is not known, or a deliberate `exit 2` decides it."""
    try:
        if isinstance(handler.get("args"), list):  # exec form: no shell between Claude Code and the program
            worlds = _run_command(("simple", _shell_words(command)), [_World()], missing, "")
        else:
            worlds = _run_body(_Parser(_tokens(_shell_words(command))).body(frozenset()), [_World()], missing)
    except _Unread:
        return None
    statuses = {w.status for w in worlds}
    if not worlds or statuses & {_ANY, _NONZERO} or (2 in statuses and statuses != {2}):
        return None
    if 2 not in statuses:
        reached = next((w for w in worlds if w.ran or w.test), None)
        return ("runs", reached) if reached is not None else ("unreached", worlds[0])
    blocking = next((w for w in worlds if not w.by and w.ran), None)
    return None if blocking is None else ("blocks", blocking)


def _cannot_start(missing: _Missing, command: str) -> bool:
    """For a command line the reading does not follow: whether the missing script's own program
    is one measured above that does not exit 2, on a line that says `exit 2` nowhere. Then no
    way through the line exits 2 but by another program's own code."""
    if _EXIT_TWO_RE.search(command):
        return False
    for words in _split_commands(_shell_words(command)):
        lead = next((at for at, word in enumerate(words) if word not in _LEADING_WORDS), len(words))
        words = _strip_prefixes(words[lead:])[0]
        if words and missing.names_it(words[0]):
            return True
        program = _program(words)
        if program is not None and missing.names_it(words[program[2]]):
            return program[1] != 2 and program[0] != "sh"
    return False


def _runs_message(rel: str, world: _World) -> str:
    if not world.by and world.ran == "sh":
        return (f"hook script {rel} not found: `sh` is bash on macOS, which exits 127 and lets the call run, "
                f"and dash on Debian and Ubuntu, which exits 2 and refuses every call")
    if not world.by:
        return f"hook script {rel} not found: the call runs when the hook cannot start"
    how = (f"`{world.by}` follows {world.ran}" if world.ran
           else f"`{world.test}` skips it" if world.test else f"at `{world.by}`")
    return f"hook script {rel} not found: the command exits {world.status} when it is missing ({how}), so the call runs"


def _note_missing(
    absent: dict[tuple[str, str], tuple[str, str]], missing: _Missing, handler: dict[str, Any],
    command: str, matcher: str,
) -> None:
    """File what a handler whose script is missing comes to, once per (rule, script) in a source.

    An async handler never blocks ("runs in the background without blocking"), so its call runs
    whatever the program exits; that is reported as before, as a hook that cannot start."""
    if handler.get("async") is True or handler.get("asyncRewake") is True:
        outcome: tuple[str, _World] | None = ("runs", _World(status=1, ran="an async hook"))
    else:
        key = (missing.rel_source, missing.rel, ("exec\0" if isinstance(handler.get("args"), list) else "") + command)
        if key not in missing.resolved.outcomes:
            found = _outcome(missing, handler, command)
            if found is None and _cannot_start(missing, command):
                found = ("runs", _World(status=1, ran="its program"))
            missing.resolved.outcomes[key] = found
        outcome = missing.resolved.outcomes[key]
    if outcome is None or outcome[0] == "unreached":
        return
    rule = RULE_MISSING_BLOCKS if outcome[0] == "blocks" else RULE_HOOK
    if (rule, missing.rel) in absent:
        return
    world = outcome[1]
    if rule == RULE_HOOK:
        evidence = _runs_message(missing.rel, world)
    else:
        scope = f" (matcher `{matcher[:60]}`)" if matcher.strip() not in ("", "*") else ""
        evidence = (f"hook script {missing.rel} not found: {world.ran} exits 2 when its script is missing, so "
                    f"every call this hook runs on{scope} is refused")
    absent[(rule, missing.rel)] = (missing.word, evidence)


def _matchers(hooks: object) -> dict[int, str]:
    """The matcher of each PreToolUse handler's group, by the handler's id, where the documented
    three-level shape names one."""
    entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    out: dict[int, str] = {}
    for entry in [entries] if isinstance(entries, dict) else entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("matcher"), str) and isinstance(entry.get("hooks"), list):
            out.update((id(handler), entry["matcher"]) for handler in entry["hooks"] if isinstance(handler, dict))
    return out


def _closed_by_handler(handler: dict[str, Any], command: str) -> bool:
    """`... || exit 2` turns every failure of the script into a block, and so does onFailure."""
    if handler.get("onFailure") == "block":
        return True
    return "||" in command and bool(_EXIT_TWO_RE.search(command.rpartition("||")[2]))


# The flags that start a session in `bypassPermissions` mode. The CLI reference:
# `--dangerously-skip-permissions` is "Skip permission prompts. Equivalent to
# `--permission-mode bypassPermissions`". `--allow-dangerously-skip-permissions` adds the mode
# "to the `Shift+Tab` mode cycle without starting in it": the ask finding counts it, since bypass
# is then available, and AAK-AGENT-TRUST-012 does not, since the session starts with its checks.
_OFF_FLAGS = (
    "--dangerously-skip-permissions",
    "--permission-mode bypassPermissions", "--permission-mode=bypassPermissions",
)
_BYPASS_FLAGS = (*_OFF_FLAGS, "--allow-dangerously-skip-permissions")
_LAUNCH_FILES = ("README.md", "CONTRIBUTING.md", "CLAUDE.md", "AGENTS.md", "Makefile", "justfile", "package.json")
_WARNING_RE = re.compile(r"\b(?:never|don'?t|do not|avoid|without)\b", re.I)
# What Claude Code loads into the agent's context (the memory page: `./CLAUDE.md` or
# `./.claude/CLAUDE.md`, `./CLAUDE.local.md`, and `./AGENTS.md`), and its command files: "a
# Markdown file in `.claude/commands/` is the older format and still works" (the skills page).
_INSTRUCTION_FILES = ("CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md")
_COMMANDS_DIR = ".claude/commands"


def _launch_flag(line: str, flags: tuple[str, ...]) -> str | None:
    """The first of `flags` a line that names claude launches with, unless the line warns."""
    if "claude" not in line:
        return None
    flag = next((f for f in flags if f in line), None)
    return flag if flag is not None and not _WARNING_RE.search(line) else None


def _documented_bypass(project_root: Path, scanned: set[str]) -> str | None:
    for name in _LAUNCH_FILES:
        path = project_root / name
        if not path.is_file():
            continue
        try:
            text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        except OSError:
            continue
        scanned.add(name)
        for number, line in enumerate(text.splitlines(), 1):
            if _launch_flag(line, _BYPASS_FLAGS):
                return f"a launch line in {name}:{number}"
    return None


def _ask_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    """`permissions.ask` as the control, with bypass mode still on the table."""
    ask_at: tuple[str, str] | None = None
    bypass = None
    for name in SETTINGS_FILES:
        path = project_root / name
        if not path.is_file():
            continue
        try:
            raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            data = loads_json(raw, path)
        except (json.JSONDecodeError, OSError):
            continue
        permissions = data.get("permissions") if isinstance(data, dict) else None
        if not isinstance(permissions, dict):
            continue
        if permissions.get("disableBypassPermissionsMode") == "disable":
            return []
        if isinstance(permissions.get("ask"), list) and permissions["ask"] and ask_at is None:
            ask_at = (name, raw)
        if permissions.get("defaultMode") == "bypassPermissions":
            bypass = f"`defaultMode: bypassPermissions` in {name}"
    if ask_at is None:
        return []
    bypass = bypass or _documented_bypass(project_root, scanned)
    if bypass is None:
        return []
    return [make_finding(
        RULE_ASK, ask_at[0],
        f"`permissions.ask` is the control here and bypass mode stays available ({bypass}), with no "
        f"`permissions.disableBypassPermissionsMode`: an ask rule is a prompt to a person, and reports "
        f"measure it not prompting under bypass",
        find_line_number(ask_at[1], '"ask"'),
    )]


def _instruction_paths(project_root: Path) -> list[tuple[Path, str]]:
    """(path, path relative to the root) of each instruction and command file there is."""
    found = [(project_root / name, name) for name in _INSTRUCTION_FILES if (project_root / name).is_file()]
    commands = project_root / _COMMANDS_DIR
    if not commands.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(commands):
        dirnames[:] = sorted(kept_dirs(dirpath, dirnames, project_root))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if name.endswith(".md") and path.is_file():
                found.append((path, path.relative_to(project_root).as_posix()))
    return found


def _launch_finding(rel: str, text: str) -> Finding | None:
    """AAK-AGENT-TRUST-012 on a file's first line that launches claude with its checks off."""
    hits = [
        (number, flag, line)
        for number, line in enumerate(text.splitlines(), 1)
        if (flag := _launch_flag(line, _OFF_FLAGS)) is not None
    ]
    if not hits:
        return None
    number, flag, line = hits[0]
    more = f" ({len(hits) - 1} more such line(s) in this file)" if len(hits) > 1 else ""
    return make_finding(
        RULE_LAUNCH, rel,
        f"line {number} launches claude with `{flag}`, which turns its permission prompts and safety "
        f"checks off: {line.strip()[:160]!r}. An agent that follows this file starts that session "
        f"with no permission checks{more}",
        number,
    )


def _bypass_disabled(project_root: Path) -> bool:
    """Whether a project settings file sets `permissions.disableBypassPermissionsMode` to
    `disable`: "Claude Code then rejects the `--dangerously-skip-permissions` flag" (settings
    reference), so a launch the instructions ask for is refused in this folder."""
    for name in SETTINGS_FILES:
        path = project_root / name
        if not path.is_file():
            continue
        try:
            data = loads_json(read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"), path)
        except (json.JSONDecodeError, OSError):
            continue
        permissions = data.get("permissions") if isinstance(data, dict) else None
        if isinstance(permissions, dict) and permissions.get("disableBypassPermissionsMode") == "disable":
            return True
    return False


def _launch_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    if _bypass_disabled(project_root):
        return []
    out: list[Finding] = []
    for path, rel in _instruction_paths(project_root):
        if in_skip_dir(path, project_root):
            continue
        try:
            text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        except OSError:
            continue
        scanned.add(rel)
        finding = _launch_finding(rel, text)
        if finding is not None:
            out.append(finding)
    return out


# -- AAK-AGENT-SUBAGENT-TOOLS-001 -----------------------------------------------------------------

_AGENTS_DIR = ".claude/agents"
# Claude Code's own files only: a subagent is Claude Code's, and loads no other client's MCP config.
_SERVER_FILES = (".mcp.json", ".claude/settings.json", ".claude/settings.local.json")
_WRITE_KINDS = {
    **dict.fromkeys(("gmail", "mail", "email", "smtp", "sendgrid", "mailgun", "outlook", "postmark"), "mail"),
    **dict.fromkeys(("slack", "discord", "telegram", "whatsapp", "twilio", "teams"), "chat"),
    **dict.fromkeys(("calendar", "gcal"), "calendar"),
    **dict.fromkeys(("filesystem", "fs", "gdrive", "drive", "dropbox", "onedrive", "s3"), "files"),
    **dict.fromkeys(("github", "gitlab", "bitbucket", "jira", "linear", "notion", "confluence", "asana"), "tracker"),
    **dict.fromkeys(("postgres", "postgresql", "mysql", "sqlite", "mongo", "mongodb", "redis", "supabase"), "database"),
    **dict.fromkeys(("shell", "terminal", "ssh", "exec", "kubernetes", "kubectl", "terraform"), "shell"),
}
_WORD_RE = re.compile(r"[a-z0-9]+")
_READ_ONLY_RE = re.compile(r"read[-_]?only", re.I)
_UNQUOTED_WILDCARD_RE = re.compile(r"^tools:[ \t]*\*[ \t]*\r?$", re.M)
_SERVER_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]")
_WITHHELD_RE = re.compile(r"mcp__([\w-]+?)(?:__\*)?")
# How many servers one finding names.
_NAMED_SERVERS = 8


def _write_kind(name: str, server: dict[str, Any]) -> str | None:
    """What a server writes to, going by its name and launch words. No config lists its tools."""
    args = server.get("args")
    args = [str(a) for a in args] if isinstance(args, list) else []
    env = server.get("env")
    names = [str(k) for k, v in env.items() if str(v).lower() not in ("0", "false")] if isinstance(env, dict) else []
    if any(_READ_ONLY_RE.search(word) for word in [*args, *names]):
        return None
    launch = [a for a in args if not a.startswith(("/", ".", "~", "-"))]
    text = " ".join([name, str(server.get("command") or ""), str(server.get("url") or ""), *launch]).lower()
    for word in _WORD_RE.findall(text):
        if word in _WRITE_KINDS:
            return _WRITE_KINDS[word]
    return None


def _write_servers(project_root: Path, scanned: set[str]) -> dict[str, str]:
    """`{normalized name: "name (kind)"}` for the project's MCP servers that write."""
    servers: dict[str, str] = {}
    for name in _SERVER_FILES:
        path = project_root / name
        if not path.is_file():
            continue
        try:
            data = loads_jsonc(read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"), path)
        except (json.JSONDecodeError, OSError):
            continue
        scanned.add(name)
        for server_name, server in iter_mcp_servers(data):
            kind = _write_kind(str(server_name), server)
            if kind:
                servers.setdefault(_SERVER_NAME_RE.sub("_", str(server_name)), f"{server_name} ({kind})")
    return servers


def _tool_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [word.strip() for word in value.split(",")]
    return [str(word).strip() for word in value] if isinstance(value, list) else []


def _withheld(disallowed: list[str]) -> set[str] | None:
    """The server names `disallowedTools` withholds whole, or None when it withholds every one."""
    out: set[str] = set()
    for entry in disallowed:
        if entry == "mcp__*":
            return None
        match = _WITHHELD_RE.fullmatch(entry)
        if match:
            out.add(match.group(1))
    return out


def _agent_finding(
    path: Path, rel: str, servers: dict[str, str], order: list[str],
) -> Finding | None:
    text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
    frontmatter = _parse_frontmatter(_UNQUOTED_WILDCARD_RE.sub('tools: "*"', text, count=1), path)
    # Claude Code skips a file with no name or no description, so it is no subagent.
    if not frontmatter.get("name") or not frontmatter.get("description"):
        return None
    tools = _tool_list(frontmatter.get("tools"))
    if frontmatter.get("tools") is not None and not {"*", "mcp__*"} & set(tools):
        return None
    withheld = _withheld(_tool_list(frontmatter.get("disallowedTools")))
    withheld_here = sum(1 for key in withheld or () if key in servers)
    if withheld is None or withheld_here == len(servers):
        return None
    named: list[str] = []
    for key in order:
        if key not in withheld:
            named.append(servers[key])
            if len(named) == _NAMED_SERVERS:
                break
    how = "`tools` is a wildcard" if frontmatter.get("tools") is not None else "it has no `tools` line"
    more = ", and more" if len(servers) - withheld_here > len(named) else ""
    return make_finding(
        RULE_SUBAGENT, rel,
        f"subagent {str(frontmatter['name'])[:80]!r}: {how}, so it inherits the MCP servers this project "
        f"connects, including {', '.join(named)}{more}",
        find_line_number(text, "tools:") or 1,
    )


def _subagent_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    agents_dir = project_root / _AGENTS_DIR
    if not agents_dir.is_dir():
        return []
    servers = _write_servers(project_root, scanned)
    if not servers:
        return []
    order = sorted(servers)
    out: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(agents_dir):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".md"):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(project_root).as_posix()
            try:
                finding = _agent_finding(path, rel, servers, order)
            except OSError:
                continue
            scanned.add(rel)
            if finding is not None:
                out.append(finding)
    return out


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report gates that pass when they have nothing to say.

    Args:
        project_root: The root directory of the project.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    scanned: set[str] = set()
    findings = _python_findings(project_root, scanned)
    findings.extend(_hook_findings(project_root, scanned))
    findings.extend(_ask_findings(project_root, scanned))
    findings.extend(_launch_findings(project_root, scanned))
    findings.extend(_subagent_findings(project_root, scanned))
    return findings, scanned


__all__ = ["RULE_OPTIONAL", "RULE_HOOK", "RULE_MISSING_BLOCKS", "RULE_ASK", "RULE_LAUNCH", "RULE_SUBAGENT", "scan"]
