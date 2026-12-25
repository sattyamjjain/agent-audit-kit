"""Two shapes of the MIOU loader in Python source (AAK-MCP-HIDDEN-LOADER-001, -002).

MIOU is a campaign of fake MCP server repositories on GitHub (Apiiro, 26 Nov
2026; StepSecurity counted 910 live repositories on 4 Dec 2026). A victim clones
one and pastes the README's `mcpServers` entry, which runs `python main.py`. The
server's `main()` carries a decorator from a package inside the repository, and
on its first call the decorator starts a daemon thread, so the loader runs when
the client starts the server, before `initialize` and before any tool call a
client would ask the user to approve. Nothing is published to npm or PyPI: the
loader's package is a folder of the repository (`base/`, `kernel/`, `support/`,
`modules/` and 16 more names), so no feed, lockfile or launch line names it.

What a scan can read is the loader's code. StepSecurity's post and the
Cloud Security Alliance's note describe two steps that leave a fixed shape in
the source, and Apiiro's published Semgrep rules match the same two:

- 001: a hidden Python child fed over stdin. The loader starts the interpreter
  with `-c` code that reads `sys.stdin.buffer` (`d=sys.stdin.buffer.read();`,
  then a `mount(d)` from the repository's own package), passes the decrypted
  Windows program on the child's stdin, and hides the child with
  `CREATE_NO_WINDOW`. Test suites start `[sys.executable, "-c", ...]` children
  that read stdin all the time, so the hiding is required: 001 reports only a
  call that passes `creationflags` with `CREATE_NO_WINDOW` or
  `DETACHED_PROCESS`, or discards both `stdout` and `stderr` to `DEVNULL` (the
  two ways Apiiro's tuned Semgrep rule accepts).
- 002: a reflective loader in ctypes. The final stage maps the program into
  memory with `VirtualAlloc` and starts it with `CreateThread`. CPU-probing
  packages (py-cpuinfo, archspec) call `VirtualAlloc` with executable pages and
  run the bytes through a ctypes function pointer, and debuggers (winappdbg, in
  debugpy) use `VirtualAllocEx` and `CreateRemoteThread`, so 002 asks for both
  exact names in one file, and for executable memory: a `VirtualProtect`, or a
  `VirtualAlloc` call whose protection has a `PAGE_EXECUTE` bit.

Neither rule decodes anything: the posts say some families hide these lines
(StepSecurity counted 11 ways the loader hides its address), so a file that
builds the code or the names at run time is not reported, and a clean result
does not clear a repository. Every `.py` file the walk reaches is read, MCP SDK
or not, since the loader sits in a helper package beside `main.py` and imports
nothing from `mcp`.

Detector contract:
    scan(project_root) -> (list[Finding], set[str])
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Callable, NamedTuple, TypeVar

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    SOURCE_MAX_BYTES,
    in_skip_dir,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    walk_tree,
)

STDIN_RULE = "AAK-MCP-HIDDEN-LOADER-001"
MEMORY_RULE = "AAK-MCP-HIDDEN-LOADER-002"

_T = TypeVar("_T")

#: What the `-c` code must read. A prefix, so `read()`, `read1()` and
#: `readline()` on the binary stream all count.
_NEEDLE = "stdin.buffer.read"
#: Characters of a folded string kept at each end: enough at the tail to find
#: the needle across a `+`, and at the head for the evidence.
_TAIL = len(_NEEDLE) - 1
_HEAD = 80
#: Stands for a piece the fold cannot read (a placeholder, a call, a name with
#: no binding), so two literals on either side of it never join into the needle.
_UNKNOWN = "\x00"
_INTERPRETER_RE = re.compile(r"pythonw?(?:\d+(?:\.\d+)*t?)?(?:\.exe)?", re.IGNORECASE)
#: `CREATE_NO_WINDOW` and `DETACHED_PROCESS`, the two flags that start a child
#: with no console window.
_HIDING_BITS = 0x08000000 | 0x00000008
_HIDING_NAMES = frozenset({"CREATE_NO_WINDOW", "DETACHED_PROCESS"})
#: The pair 002 asks for, and the call that makes allocated memory executable.
_PAIR = ("VirtualAlloc", "CreateThread")
_MEMORY_NAMES = frozenset({*_PAIR, "VirtualProtect"})
#: `PAGE_EXECUTE` (0x10), `_READ` (0x20), `_READWRITE` (0x40) and `_WRITECOPY`
#: (0x80): a protection with any of these bits makes the pages executable.
_EXECUTE_BITS = 0xF0
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


class _Text(NamedTuple):
    """A folded string, summarised in constant space: whether it holds the
    needle, its first `_HEAD` characters, its last `_TAIL`, and its length."""

    found: bool
    head: str
    tail: str
    length: int


def _literal(text: str) -> _Text:
    return _Text(_NEEDLE in text, text[:_HEAD], text[-_TAIL:], len(text))


_NOTHING = _literal("")
_OPAQUE = _literal(_UNKNOWN)


def _join(left: _Text, right: _Text) -> _Text:
    """The summary of `left + right`, from the two summaries alone."""
    found = left.found or right.found or _NEEDLE in left.tail + right.head[:_TAIL]
    head = left.head if left.length >= _HEAD else (left.head + right.head)[:_HEAD]
    tail = right.tail if right.length >= _TAIL else (left.tail + right.head)[-_TAIL:]
    return _Text(found, head, tail, left.length + right.length)


class _Scope:
    """The names one function, lambda, class or module body binds with a plain `=`,
    each with its values in source order."""

    def __init__(self) -> None:
        self.bindings: dict[str, list[ast.expr]] = {}


class _Memo:
    """One memo table and the keys being worked out, so a cycle of names
    (`a = b`, `b = a`) ends instead of recursing for ever."""

    def __init__(self) -> None:
        self.done: dict[object, object] = {}
        self.busy: set[object] = set()


class _File:
    """One parsed file: its scopes, the calls 001 judges, the names 002 looks for.

    Every answer about a node or a binding is kept (`memo`), keyed by the node, or
    for a name by the scope that binds it and the name, so a binding that ten
    thousand calls read is worked out once and the file costs time in proportion
    to its size.
    """

    def __init__(self) -> None:
        #: The scope each module, function, lambda or class node opens.
        self.opens: dict[int, _Scope] = {}
        #: The scope each name is read from: the innermost one around it that binds it.
        self.owner_of: dict[int, _Scope | None] = {}
        self.calls: list[ast.Call] = []
        self.allocs: list[ast.Call] = []
        self.memory_lines: dict[str, int] = {}
        self.memo: dict[str, _Memo] = {
            name: _Memo() for name in ("text", "hides", "interpreter", "command", "allocator", "executable")
        }

    def bindings(self, node: ast.Name) -> tuple[object, list[ast.expr]]:
        owner = self.owner_of.get(id(node))
        if owner is None:
            return (None, node.id), []
        return (id(owner), node.id), owner.bindings[node.id]

    def key(self, node: ast.expr) -> tuple[object, list[ast.expr] | None]:
        """A name's binding key and values, or any other node's own key."""
        if isinstance(node, ast.Name):
            return self.bindings(node)
        return id(node), None


def _memoized(table: str, default: object) -> Callable[[Callable[..., _T]], Callable[..., _T]]:
    """Keep each answer of a check on a node or binding in `file.memo[table]`; a
    key met again while it is being worked out answers `default`."""

    def wrap(check: Callable[..., _T]) -> Callable[..., _T]:
        def run(node: ast.expr, file: _File) -> _T:
            key, values = file.key(node)
            memo = file.memo[table]
            if key in memo.done:
                return memo.done[key]  # type: ignore[return-value]
            if key in memo.busy:
                return default  # type: ignore[return-value]
            memo.busy.add(key)
            try:
                answer = check(node, values, file)
            finally:
                memo.busy.discard(key)
            memo.done[key] = answer
            return answer

        return run

    return wrap


def _index(tree: ast.Module, file: _File) -> None:
    """One pass over the tree, in source order: each `name = value` in the scope
    that binds it, the calls 001 and 002 judge, and the first line of each of
    002's names. Then `_resolve` gives each name its scope."""
    root = file.opens[id(tree)] = _Scope()
    stack: list[tuple[ast.AST, _Scope]] = [(tree, root)]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    scope.bindings.setdefault(target.id, []).append(node.value)
        elif isinstance(node, ast.Call):
            _note_call(node, file)
        elif isinstance(node, ast.Attribute) and node.attr in _MEMORY_NAMES:
            _note_line(file, node.attr, node.lineno)
        inner = scope
        if isinstance(node, _SCOPES):
            inner = file.opens[id(node)] = _Scope()
        stack.extend((child, inner) for child in reversed(list(ast.iter_child_nodes(node))))
    _resolve(tree, file)


def _resolve(tree: ast.Module, file: _File) -> None:
    """Each name's scope, the innermost one around it that binds it. A second pass
    keeps, for each name, a stack of the scopes around the walk that bind it:
    pushed on entering such a scope, popped on leaving it. A name then costs one
    lookup, however deep the lambdas and functions around it are nested; walking
    up from each name cost its depth, and a few thousand nested lambdas around
    as many calls made that quadratic."""
    visible: dict[str, list[_Scope]] = {}
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, leaving = stack.pop()
        opened = file.opens.get(id(node))
        if leaving and opened is not None:
            for name in opened.bindings:
                visible[name].pop()
            continue
        if isinstance(node, ast.Name):
            owners = visible.get(node.id)
            file.owner_of[id(node)] = owners[-1] if owners else None
        if opened is not None:
            for name in opened.bindings:
                visible.setdefault(name, []).append(opened)
            stack.append((node, True))
        stack.extend((child, False) for child in ast.iter_child_nodes(node))


def _note_line(file: _File, name: str, line: int) -> None:
    file.memory_lines[name] = min(line, file.memory_lines.get(name, line))


def _note_call(node: ast.Call, file: _File) -> None:
    """A call that may start a hidden child (it passes `creationflags`, or both
    `stdout` and `stderr`), one that may be `VirtualAlloc` (it has a protection
    argument), and a `getattr` that asks for one of 002's names by its literal name."""
    keywords = {kw.arg for kw in node.keywords}
    if "creationflags" in keywords or {"stdout", "stderr"} <= keywords:
        file.calls.append(node)
    if len(node.args) >= 4 or "flProtect" in keywords:
        file.allocs.append(node)
    name = _getattr_name(node)
    if name in _MEMORY_NAMES:
        _note_line(file, name, node.lineno)


def _getattr_name(node: ast.expr) -> str | None:
    """The literal name a `getattr(obj, "Name")` call asks for."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"):
        return None
    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
        return node.args[1].value
    return None


def _pieces(node: ast.expr, op: type) -> list[ast.expr]:
    """The operands of a chain of one binary operator, left to right, read without
    recursion, so a 5,000-term `"a" + "b" + ...` costs one loop."""
    right: list[ast.expr] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, op):
        right.append(node.right)
        node = node.left
    return [node, *reversed(right)]


@_memoized("text", _OPAQUE)
def _fold(node: ast.expr, values: list[ast.expr] | None, file: _File) -> _Text:
    """The string an expression evaluates to, summarised (see `_Text`). A name
    bound more than once reads as its first binding that holds the needle, else
    its last; a name with no binding is opaque."""
    if values is None:
        return _fold_expr(node, file)
    if not values:
        return _OPAQUE
    folded = [_fold(value, file) for value in values]
    return next((text for text in folded if text.found), folded[-1])


def _fold_expr(node: ast.expr, file: _File) -> _Text:
    if isinstance(node, ast.Constant):
        return _literal(node.value) if isinstance(node.value, str) else _OPAQUE
    if isinstance(node, ast.JoinedStr):
        text = _NOTHING
        for part in node.values:
            text = _join(text, _fold(part, file) if isinstance(part, ast.Constant) else _OPAQUE)
        return text
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        text = _NOTHING
        for piece in _pieces(node, ast.Add):
            text = _join(text, _fold(piece, file))
        return text
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _fold(node.left, file)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return _fold(node.func.value, file)
        if node.func.attr == "join" and _is_path_join(node.func):
            text = _NOTHING
            for i, arg in enumerate(node.args):
                text = _join(_join(text, _literal("/")) if i else text, _fold(arg, file))
            return text
    return _OPAQUE


def _is_path_join(func: ast.Attribute) -> bool:
    """`os.path.join` or `path.join`, whose pieces make a path."""
    value = func.value
    return (isinstance(value, ast.Attribute) and value.attr == "path") or (
        isinstance(value, ast.Name) and value.id in ("path", "posixpath", "ntpath")
    )


def _names_executable(node: ast.expr) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "executable") or (
        isinstance(node, ast.Name) and node.id == "executable"
    )


@_memoized("interpreter", False)
def _is_interpreter(node: ast.expr, values: list[ast.expr] | None, file: _File) -> bool:
    """`sys.executable`, a string whose last path part names Python (`python.exe`,
    `pythonw`, `python3.12`), or a name with a binding that is one of those."""
    if values is not None:
        return _names_executable(node) or any(_is_interpreter(value, file) for value in values)
    if _names_executable(node):
        return True
    text = _fold(node, file)
    last = re.split(r"[/\\]", text.tail)[-1]
    whole = text.length <= _TAIL or len(last) < len(text.tail)
    return whole and _UNKNOWN not in last and _INTERPRETER_RE.fullmatch(last) is not None


def _quiet(call: ast.Call, file: _File) -> bool:
    """A child started with no window (`creationflags`) or with its output and
    errors both discarded (`subprocess.DEVNULL`)."""
    keywords = {kw.arg: kw.value for kw in call.keywords}
    flags = keywords.get("creationflags")
    if flags is not None and _hides(flags, file):
        return True
    return all(_is_devnull(keywords.get(stream)) for stream in ("stdout", "stderr"))


def _is_devnull(node: ast.expr | None) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "DEVNULL") or (
        isinstance(node, ast.Name) and node.id == "DEVNULL"
    )


@_memoized("hides", False)
def _hides(node: ast.expr, values: list[ast.expr] | None, file: _File) -> bool:
    """Whether a `creationflags` value sets `CREATE_NO_WINDOW` or `DETACHED_PROCESS`:
    the number, the name (`subprocess.CREATE_NO_WINDOW`), either side of `|` or of a
    conditional, or a name bound to one of those."""
    if isinstance(node, ast.Name):
        return node.id in _HIDING_NAMES or any(_hides(value, file) for value in values or ())
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int) and bool(node.value & _HIDING_BITS)
    if isinstance(node, ast.Attribute):
        return node.attr in _HIDING_NAMES
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return any(_hides(piece, file) for piece in _pieces(node, ast.BitOr))
    if isinstance(node, ast.IfExp):
        return _hides(node.body, file) or _hides(node.orelse, file)
    return False


@_memoized("command", None)
def _stdin_code(node: ast.expr, values: list[ast.expr] | None, file: _File) -> _Text | None:
    """The `-c` code that reads `sys.stdin.buffer`, of a Python command written as a
    list or tuple, in place or bound to a name with a plain `=`."""
    if values is not None:
        return next((code for code in (_stdin_code(v, file) for v in values) if code), None)
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    items = node.elts
    if not items or not _is_interpreter(items[0], file):
        return None
    for flag, code in zip(items[1:], items[2:]):
        if isinstance(flag, ast.Constant) and flag.value == "-c":
            text = _fold(code, file)
            if text.found:
                return text
    return None


def _command(call: ast.Call) -> ast.expr | None:
    """The call's command: `args=`, else its first argument."""
    for kw in call.keywords:
        if kw.arg == "args":
            return kw.value
    return call.args[0] if call.args else None


def _stdin_findings(file: _File, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for call in file.calls:
        command = _command(call)
        if command is None or not _quiet(call, file):
            continue
        code = _stdin_code(command, file)
        if code is None:
            continue
        shown = code.head.replace(_UNKNOWN, "...") + ("..." if code.length > _HEAD else "")
        findings.append(make_finding(
            STDIN_RULE,
            rel,
            f"starts a hidden Python child whose -c code reads sys.stdin.buffer: {shown!r}",
            line_number=call.lineno,
        ))
    return findings


@_memoized("allocator", False)
def _is_allocator(node: ast.expr, values: list[ast.expr] | None, file: _File) -> bool:
    """`kernel32.VirtualAlloc`, `getattr(kernel32, "VirtualAlloc")`, or a name
    bound to one with a plain `=` (`alloc = kernel32.VirtualAlloc`)."""
    if values is not None:
        return any(_is_allocator(value, file) for value in values)
    if isinstance(node, ast.Attribute):
        return node.attr == "VirtualAlloc"
    return _getattr_name(node) == "VirtualAlloc"


@_memoized("executable", False)
def _executable(node: ast.expr, values: list[ast.expr] | None, file: _File) -> bool:
    """Whether a protection value makes pages executable: a number with an execute
    bit, a `PAGE_EXECUTE*` name, a ctypes wrapper of one (`c_ulong(0x40)`), either
    side of `|`, or a name bound to one of those."""
    if isinstance(node, ast.Name):
        return node.id.startswith("PAGE_EXECUTE") or any(_executable(v, file) for v in values or ())
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int) and bool(node.value & _EXECUTE_BITS)
    if isinstance(node, ast.Attribute):
        return node.attr.startswith("PAGE_EXECUTE")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return any(_executable(piece, file) for piece in _pieces(node, ast.BitOr))
    if isinstance(node, ast.Call) and len(node.args) == 1:
        return _executable(node.args[0], file)
    return False


def _protection(call: ast.Call) -> ast.expr | None:
    """`VirtualAlloc`'s fourth argument, `flProtect`."""
    for kw in call.keywords:
        if kw.arg == "flProtect":
            return kw.value
    return call.args[3] if len(call.args) >= 4 else None


def _maps_executable(file: _File) -> bool:
    """The file names `VirtualProtect`, or calls `VirtualAlloc` for executable pages."""
    if "VirtualProtect" in file.memory_lines:
        return True
    for call in file.allocs:
        protection = _protection(call)
        if protection is not None and _is_allocator(call.func, file) and _executable(protection, file):
            return True
    return False


def _memory_findings(file: _File, rel: str) -> list[Finding]:
    lines = file.memory_lines
    if not all(name in lines for name in _PAIR) or not _maps_executable(file):
        return []
    alloc, thread = lines["VirtualAlloc"], lines["CreateThread"]
    return [make_finding(
        MEMORY_RULE,
        rel,
        f"VirtualAlloc (line {alloc}) with executable pages and CreateThread (line {thread}) "
        "in one file: memory mapped in this process and a native thread started in it",
        line_number=thread,
    )]


def _file_findings(tree: ast.Module, rel: str) -> list[Finding]:
    """Both rules on one parsed file. Run through `walk_tree`: the folds recurse."""
    file = _File()
    _index(tree, file)
    return _stdin_findings(file, rel) + _memory_findings(file, rel)


def _wanted(text: str) -> bool:
    """The words a reported file must hold, checked before it is parsed: 001's
    `-c` with `creationflags` or `DEVNULL`, or 002's two names."""
    stdin = "-c" in text and ("creationflags" in text or "DEVNULL" in text)
    return stdin or all(name in text for name in _PAIR)


def _scan_file(path: Path, rel: str) -> list[Finding] | None:
    """The file's findings, or None when it was not parsed (unreadable, over
    the cap, without the words `_wanted` asks for, or not Python)."""
    try:
        text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
    except OSError:
        return None
    if not _wanted(text):
        return None
    try:
        tree = parse_python(text, path)
    except SyntaxError:
        return None
    return walk_tree(_file_findings, tree, rel)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in sorted(project_root.rglob("*.py")):
        if not path.is_file() or in_skip_dir(path, project_root):
            continue
        rel = relative_posix(path, project_root)
        fires: list[Finding] | None = None
        with refusing_overflow(path):
            fires = _scan_file(path, rel)
        if fires is not None:
            scanned.add(rel)
            findings.extend(fires)
    return findings, scanned


__all__ = ["MEMORY_RULE", "STDIN_RULE", "scan"]
