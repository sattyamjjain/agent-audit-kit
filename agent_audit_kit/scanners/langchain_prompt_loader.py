"""AAK-LANGCHAIN-PROMPT-LOADER-PATH-001 — LangChain load_prompt path traversal.

CVE-2026-34070 (CVSS 7.5): `langchain.prompts.load_prompt(path)` and
`PromptTemplate.from_file(path)` accept the `lc://` URI scheme + raw
file paths and resolve them without anchoring. A crafted prompt path
reads arbitrary files. Patched in `langchain-core>=0.3.74`.

The scanner fires when the path argument is non-constant AND there is
a taint source in the same function (request body / CLI args / env
read). It suppresses on a call into
`agent_audit_kit.checks.path_under_root`.

AAK-PROMPT-TEMPLATE-001 reads the same library's prompt templates. LangChain
renders a template whose `template_format` is `"jinja2"` with Jinja2, so a
template is code there, not text: whoever writes it reaches Jinja2's
expressions when the prompt is formatted. The rule reports such a template
built from text the code does not fix: a parameter of the enclosing function,
a request, the command line, the environment, `input()`, or a file at a path
taken from one of those, followed through the function's own assignments (and
the module's) for up to `_HOPS` names. A template the code passes through a
call of its own first is not followed. Each name is judged once per hop count
(`_Jinja.memo`), so a file of many calls on one name stays linear.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import (
    SOURCE_MAX_BYTES,
    in_skip_dir,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    source_lines,
    walk_nodes,
    walk_tree,
)


# The imported names stop at the next `from langchain... import` on the line,
# which reads on itself: with `[^\n]*` alone a line of such imports and no
# matching name was read to its end once per import.
_LANGCHAIN_FROM = r"from\s+langchain(?:\.[\w.]+)?\s+import"
_LANGCHAIN_IMPORT_RE = re.compile(
    r"""
    (?:
        """ + _LANGCHAIN_FROM + r"""(?:(?!""" + _LANGCHAIN_FROM + r""")[^\n])*\b(?:load_prompt|PromptTemplate)\b
      | from\s+langchain_core\.prompts\s+import\b
      | import\s+langchain_core\.prompts
      | import\s+langchain\.prompts
    )
    """,
    re.VERBOSE,
)
_TAINT_RE = re.compile(
    r"""
    (?:
        \brequest\.(?:json|body|args|form|data|values|files)\b
      | \brequest\s*\.\s*get_json
      | \bawait\s+request\.json\(\)
      | \bsys\.argv\b
      | \bos\.environ\b
      | \bos\.getenv
      | \bargparse\.\w+\.parse_args
    )
    """,
    re.VERBOSE,
)
_GUARD_RE = re.compile(
    r"""
    (?:
        \bpath_under_root\s*\(
      | \bagent_audit_kit\.checks\.path_under_root
      | \bos\.path\.realpath\s*\(
    )
    """,
    re.VERBOSE,
)
# Exempt: legitimate object-store backends.
_EXEMPT_RE = re.compile(
    r"""
    (?:
        langchain_community\.storage\.s3
      | langchain_community\.document_loaders\.S3FileLoader
      | requests\.get\([^)]+\)\.text
    )
    """,
    re.VERBOSE,
)


def _func_body(text: str, node: ast.AST) -> str:
    """The function's source lines, cut from lines split once per file
    (`source_lines`). Splitting the whole file again for each function made
    20,000 one-line functions take 6.9 s."""
    lines = source_lines(text)
    start = max(0, getattr(node, "lineno", 1) - 1)
    end_lineno = getattr(node, "end_lineno", node.lineno) or node.lineno  # type: ignore[attr-defined]
    end = min(len(lines), end_lineno)
    return "\n".join(lines[start:end])


def _walk_python(
    text: str, path: Path, project_root: Path, scanned: set[str], tree: ast.Module | None = None
) -> list[Finding]:
    if not _LANGCHAIN_IMPORT_RE.search(text):
        return []
    if tree is None:
        try:
            tree = parse_python(text, path)
        except SyntaxError:
            return []
    findings: list[Finding] = []
    rel = relative_posix(path, project_root)

    def _body_has(searched: dict[str, bool], pattern: re.Pattern[str], body: str) -> bool:
        """`pattern.search(body)`, once per pattern for one function's body.
        Searching it again for every `load_prompt` call in the function made
        one function of 10,000 such calls take 34 s."""
        found = searched.get(pattern.pattern)
        if found is None:
            found = searched[pattern.pattern] = pattern.search(body) is not None
        return found

    def _scan_call(call: ast.Call, parent_body: str, searched: dict[str, bool]) -> None:
        callee = ""
        if isinstance(call.func, ast.Attribute):
            callee = call.func.attr
        elif isinstance(call.func, ast.Name):
            callee = call.func.id
        if callee not in {"load_prompt", "from_file"}:
            return
        # First positional or `path=` / `template_file=` kwarg.
        path_node: ast.AST | None = None
        if call.args:
            path_node = call.args[0]
        for kw in call.keywords:
            if kw.arg in {"path", "template_file", "file_path"}:
                path_node = kw.value
                break
        if path_node is None or isinstance(path_node, ast.Constant):
            return
        if _body_has(searched, _GUARD_RE, parent_body):
            return
        if _body_has(searched, _EXEMPT_RE, parent_body):
            return
        if not _body_has(searched, _TAINT_RE, parent_body):
            return
        findings.append(make_finding(
            "AAK-LANGCHAIN-PROMPT-LOADER-PATH-001",
            rel,
            f"{callee}(...) called with a non-constant path inside a "
            "function that reads from request / argv / env. CVE-2026-"
            "34070 path traversal — anchor the path with "
            "agent_audit_kit.checks.path_under_root or bump "
            "langchain-core to >= 0.3.74.",
            line_number=call.lineno,
        ))

    class V(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            body = _func_body(text, node)
            searched: dict[str, bool] = {}
            for child in walk_nodes(node):
                if isinstance(child, ast.Call):
                    _scan_call(child, body, searched)
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            body = _func_body(text, node)
            searched: dict[str, bool] = {}
            for child in walk_nodes(node):
                if isinstance(child, ast.Call):
                    _scan_call(child, body, searched)
            self.generic_visit(node)

    walk_tree(V().visit, tree)
    if findings:
        scanned.add(rel)
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    scanned: set[str] = set()
    findings: list[Finding] = []
    for path in sorted(project_root.rglob("*.py")):
        if in_skip_dir(path, project_root):
            continue
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
        except OSError:
            continue
        loader = _LANGCHAIN_IMPORT_RE.search(text) is not None
        jinja = "jinja2" in text and "langchain" in text
        if not (loader or jinja):
            continue
        try:
            tree = parse_python(text, path)
        except SyntaxError:
            continue
        rel = relative_posix(path, project_root)
        with refusing_overflow(path):
            found = _walk_python(text, path, project_root, scanned, tree) if loader else []
            if jinja:
                scanned.add(rel)
                # The collection is iterative; following a read nested in a read
                # recurses, so it runs with walk_tree's headroom.
                found.extend(walk_tree(_jinja_findings, tree, rel))
            findings.extend(found)
    return findings, scanned


# ---------------------------------------------------------------------------
# AAK-PROMPT-TEMPLATE-001: a Jinja2 prompt template built from text the code does not fix
# ---------------------------------------------------------------------------

PROMPT_TEMPLATE_RULE = "AAK-PROMPT-TEMPLATE-001"

#: The prompt-template classes whose constructors take `template_format`.
_TEMPLATE_CLASSES = frozenset({
    "PromptTemplate", "ChatPromptTemplate", "SystemMessagePromptTemplate", "HumanMessagePromptTemplate",
    "AIMessagePromptTemplate", "ChatMessagePromptTemplate",
})
_CHAT_CLASSES = frozenset({"ChatPromptTemplate"})
_FILE_METHODS = frozenset({"from_file", "from_template_file"})
#: How many local names a template is followed through.
_HOPS = 3
_REQUEST_NAMES = frozenset({"request", "req"})
_OPENERS = frozenset({"open", "io.open", "codecs.open"})
#: Calls that build a path or a string out of their arguments, followed through.
_BUILDERS = frozenset({"os.path.join", "Path", "pathlib.Path", "PurePath", "pathlib.PurePath", "str"})


def _dotted(node: ast.AST) -> str:
    """`a.b.c` for a chain of names and attributes, `""` for anything else."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def _chain_root(node: ast.AST) -> ast.AST:
    """The innermost value of an attribute, subscript, call or await chain."""
    while True:
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Await):
            node = node.value
        else:
            return node


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _argument(call: ast.Call, name: str) -> ast.AST | None:
    """The first positional argument, or the keyword `name`."""
    return call.args[0] if call.args else _keyword(call, name)


def _params(func: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = func.args
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names.update(a.arg for a in (args.vararg, args.kwarg) if a is not None)
    return names - {"self", "cls"}


class _Jinja:
    """One parsed file: its LangChain imports, its scopes, and the template calls in them.

    A scope is a function (keyed by `id` of its node) or the module (0). Names
    are looked up in the call's own function, then in the module; a closure's
    outer function is not read.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.classes: dict[str, str] = {}   # local name -> template class
        self.modules: set[str] = set()      # local names bound to a langchain module
        self.assigned: dict[int, dict[str, list[ast.AST]]] = {}
        self.opened: dict[int, dict[str, ast.AST]] = {}   # `with open(P) as f`: f -> P
        self.params: dict[int, set[str]] = {}
        self.calls: list[tuple[ast.Call, int]] = []
        self.memo: dict[tuple[int, str, int], str | None] = {}
        self._collect(tree)

    def _collect(self, tree: ast.Module) -> None:
        # One iterative pass, each node with the scope it sits in: no recursion,
        # whatever the nesting.
        stack: list[tuple[ast.AST, int]] = [(tree, 0)]
        while stack:
            node, scope = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = id(node)
                self.params[scope] = _params(node)
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("langchain"):
                for alias in node.names:
                    if alias.name in _TEMPLATE_CLASSES:
                        self.classes[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("langchain"):
                        self.modules.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.assigned.setdefault(scope, {}).setdefault(target.id, []).append(node.value)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    expr, bound = item.context_expr, item.optional_vars
                    if (isinstance(bound, ast.Name) and isinstance(expr, ast.Call)
                            and _dotted(expr.func) in _OPENERS and expr.args):
                        self.opened.setdefault(scope, {})[bound.id] = expr.args[0]
            elif isinstance(node, ast.Call):
                self.calls.append((node, scope))
            stack.extend((child, scope) for child in ast.iter_child_nodes(node))
        self.calls.sort(key=lambda item: (item[0].lineno, item[0].col_offset))

    # ---- which template call ------------------------------------------------

    def _class_of(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.classes.get(node.id)
        if isinstance(node, ast.Attribute) and node.attr in _TEMPLATE_CLASSES:
            root = _chain_root(node)
            if isinstance(root, ast.Name) and root.id in self.modules:
                return node.attr
        return None

    def _template_call(self, call: ast.Call) -> tuple[str, str] | None:
        """(class, method) of a template constructor; `__init__` for the class itself."""
        cls = self._class_of(call.func)
        if cls is not None:
            return cls, "__init__"
        if isinstance(call.func, ast.Attribute):
            cls = self._class_of(call.func.value)
            if cls is not None:
                return cls, call.func.attr
        return None

    def _templates(self, call: ast.Call, cls: str, method: str) -> list[tuple[ast.AST, bool]]:
        """The template expressions a call renders, each with whether it is a file's path."""
        if method in _FILE_METHODS:
            path = _argument(call, "template_file")
            return [(path, True)] if path is not None else []
        if cls in _CHAT_CLASSES and method in ("__init__", "from_messages"):
            messages = _argument(call, "messages")
            out: list[tuple[ast.AST, bool]] = []
            if isinstance(messages, (ast.List, ast.Tuple)):
                for item in messages.elts:
                    if isinstance(item, (ast.Tuple, ast.List)) and len(item.elts) >= 2:
                        out.append((item.elts[1], False))
            return out
        template: ast.AST | None = None
        if method == "from_template":
            template = _argument(call, "template")
        elif method == "__init__" and cls == "PromptTemplate":
            template = _keyword(call, "template")
        return [(template, False)] if template is not None else []

    # ---- where a value comes from -------------------------------------------

    def _origin(self, expr: ast.AST, scope: int, hops: int) -> str | None:
        """Where the text of `expr` comes from, or None when the code fixes it."""
        stack = [expr]
        while stack:
            node = stack.pop()
            found = self._leaf(node, scope, hops)
            if found is not None:
                return found
            if isinstance(node, ast.BinOp):
                stack.extend((node.right, node.left))
            elif isinstance(node, ast.JoinedStr):
                stack.extend(reversed(node.values))
            elif isinstance(node, (ast.FormattedValue, ast.Await)):
                stack.append(node.value)
            elif isinstance(node, ast.Call) and _dotted(node.func) in _BUILDERS:
                stack.extend(reversed(node.args))
        return None

    def _leaf(self, node: ast.AST, scope: int, hops: int) -> str | None:
        if isinstance(node, ast.Name):
            return self._name(node.id, scope, hops)
        if isinstance(node, ast.Call):
            return self._call_origin(node, scope, hops)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._read(node)
        return None

    def _read(self, node: ast.AST) -> str | None:
        """A request, command line or environment read, by the chain's root."""
        root = _chain_root(node)
        if isinstance(root, ast.Name) and root.id in _REQUEST_NAMES:
            return "a request"
        dotted = _dotted(node.value if isinstance(node, ast.Subscript) else node)
        if dotted.startswith("os.environ"):
            return "the environment"
        if dotted.startswith("sys.argv"):
            return "the command line"
        return None

    def _call_origin(self, call: ast.Call, scope: int, hops: int) -> str | None:
        name = _dotted(call.func)
        if name in ("os.getenv", "os.environ.get"):
            return "the environment"
        if name == "input":
            return "`input()`"
        if not isinstance(call.func, ast.Attribute):
            return None
        read = self._read(call.func)
        if read is not None:
            return read
        if call.func.attr in ("read", "read_text"):
            path = self._file_path(call.func.value, scope, call.func.attr)
            if path is not None:
                inner = self._origin(path, scope, hops)
                return f"a file at a path from {inner}" if inner is not None else None
        return None

    def _file_path(self, receiver: ast.AST, scope: int, method: str) -> ast.AST | None:
        """The path a `.read()` or `.read_text()` reads from, where the code says it."""
        if method == "read_text":
            return receiver
        if isinstance(receiver, ast.Call) and _dotted(receiver.func) in _OPENERS and receiver.args:
            return receiver.args[0]
        if isinstance(receiver, ast.Name):
            return self.opened.get(scope, {}).get(receiver.id)
        return None

    def _name(self, name: str, scope: int, hops: int) -> str | None:
        if scope and name in self.params.get(scope, ()):
            return f"the parameter `{name}`"
        if hops <= 0:
            return None
        key = (scope, name, hops)
        if key in self.memo:
            return self.memo[key]
        self.memo[key] = None  # a name assigned from itself is no source
        values = self.assigned.get(scope, {}).get(name)
        home = scope
        if values is None and scope:
            values, home = self.assigned.get(0, {}).get(name), 0
        found = None
        for value in values or ():
            found = self._origin(value, home, hops - 1)
            if found is not None:
                break
        self.memo[key] = found
        return found

    # ---- findings -----------------------------------------------------------

    def findings(self, rel: str) -> list[Finding]:
        if not self.classes and not self.modules:
            return []
        out: list[Finding] = []
        for call, scope in self.calls:
            kind = self._template_call(call)
            if kind is None:
                continue
            fmt = _keyword(call, "template_format")
            if not (isinstance(fmt, ast.Constant) and fmt.value == "jinja2"):
                continue
            cls, method = kind
            for template, is_path in self._templates(call, cls, method):
                origin = self._origin(template, scope, _HOPS)
                if origin is None:
                    continue
                if is_path:
                    origin = f"a file at a path from {origin}"
                shown = cls if method == "__init__" else f"{cls}.{method}"
                out.append(make_finding(
                    PROMPT_TEMPLATE_RULE, rel,
                    f"`{shown}(..., template_format=\"jinja2\")` renders a template taken from {origin}: "
                    "whoever writes that text writes Jinja2 that runs when the prompt is formatted",
                    call.lineno,
                ))
                break
        return out


def _jinja_findings(tree: ast.Module, rel: str) -> list[Finding]:
    return _Jinja(tree).findings(rel)
