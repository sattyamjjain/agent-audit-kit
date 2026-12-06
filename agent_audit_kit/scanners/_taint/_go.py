"""Go adapter for the taint engine.

Sources are the arguments of a tool handler, recognised by how an MCP SDK
registers it:

  mcp-go (mark3labs)   `s.AddTool(tool, handler)` with `handler(ctx, request
                       mcp.CallToolRequest)`: what `request.GetArguments()`,
                       `GetRawArguments()`, `RequireString(...)`,
                       `GetString(...)` and their slice forms return,
                       `request.Params.Arguments`, and the destination of
                       `request.BindArguments(&v)`; through
                       `mcp.NewTypedToolHandler(h)` or
                       `NewStructuredToolHandler(h)`, `h`'s third parameter too
  MCP Go SDK           `mcp.AddTool(server, tool, handler)` with `handler(ctx,
                       req *mcp.CallToolRequest, in In)`: `in`, and
                       `req.Params.Arguments`
  MCP Go SDK, raw      `server.AddTool(tool, handler)` with `handler(ctx, req
                       *mcp.CallToolRequest)`: `req.Params.Arguments`, and so
                       the destination of `json.Unmarshal(req.Params.Arguments, &v)`

The handler is a function literal, or a function or method the same file
declares, named at the registration. A file is parsed only when it calls
`AddTool` and imports one of the two SDKs.

Sinks, each in its own rule: GO-001 `exec.Command` / `exec.CommandContext`
whose program is the argument, or a shell given `-c` and the argument; GO-003
an `os` or `io/ioutil` call that reads, writes, creates, removes or renames the
file a path names, through `filepath.Join` and the rest; GO-004 the URL of
`http.Get`, `Head`, `Post`, `PostForm`, `http.NewRequest(WithContext)` or an
`http.Client`'s same methods; GO-005 a `database/sql` query built by
`fmt.Sprintf`, `+` or a `strings.Builder` from the argument. A path is cleared
by `filepath.IsLocal`, a checked `filepath.Rel`, a `strings.HasPrefix` on a
cleaned path, or a call whose name says it checks containment, in an `if`
condition earlier in the block; a call on an `os.Root` is not a sink.
"""

from __future__ import annotations

import functools
import re
from typing import Any

from ._clike import (
    BUILT,
    CONTAINMENT_NAME_RE,
    FIXED_HOST_RE,
    Call,
    Entry,
    Family,
    File,
    Param,
    Syntax,
    Unit,
    named,
)
from ._core import ALL, HTTP, MAX_ENTRY_POINTS, PATH, SHELL, SQL, EntryPoint

GRAMMAR = "tree-sitter-go"

_MARK3LABS = "github.com/mark3labs/mcp-go"
_GO_SDK = "github.com/modelcontextprotocol/go-sdk"
# A file is parsed only when it calls `AddTool` and names one of the two SDKs.
_ADD_TOOL_RE = re.compile(r"\bAddTool\s*\(")
_SDK_RE = re.compile(re.escape(_MARK3LABS) + "|" + re.escape(_GO_SDK))

_PARAMS = ("Params", "Arguments")
# mcp-go getters that return what the caller sent as text or as a whole; the
# number and bool getters return values that carry nothing to a sink.
_MCPGO_GETTERS = (
    "GetArguments", "GetRawArguments", "RequireString", "GetString", "RequireStringSlice",
    "GetStringSlice", "BindArguments",
)
_MCPGO_ROOTS: tuple[tuple[str, ...], ...] = (_PARAMS,) + tuple((name,) for name in _MCPGO_GETTERS)
_TYPED_WRAPPERS = frozenset({"NewTypedToolHandler", "NewStructuredToolHandler"})

_SHELLS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/bash",
    "/usr/bin/env", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-Command", "-command", "-EncodedCommand"})

# (package, function) -> how many leading arguments are paths.
_FILE_SINKS: dict[tuple[str, str], int] = {
    **{("os", name): 1 for name in (
        "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Remove", "RemoveAll", "Mkdir",
        "MkdirAll", "Truncate",
    )},
    ("os", "Rename"): 2,
    ("io/ioutil", "ReadFile"): 1,
    ("io/ioutil", "WriteFile"): 1,
}
# (function) -> index of the URL argument, in net/http.
_HTTP_FUNCS = {"Get": 0, "Head": 0, "Post": 0, "PostForm": 0, "NewRequest": 1, "NewRequestWithContext": 2}
_CLIENT_METHODS = frozenset({"Get", "Head", "Post", "PostForm"})
# database/sql methods and the index of their query.
_SQL_METHODS = {
    "Query": 0, "QueryRow": 0, "Exec": 0, "Prepare": 0,
    "QueryContext": 1, "QueryRowContext": 1, "ExecContext": 1, "PrepareContext": 1,
}
_PATH_PASS = frozenset({"Join", "Clean", "Abs", "FromSlash", "ToSlash", "Dir", "EvalSymlinks", "VolumeName"})
_PATH_NORMALISING = frozenset({"Join", "Clean", "Abs", "EvalSymlinks"})
_STRINGS_PASS = frozenset({
    "TrimSpace", "Trim", "TrimLeft", "TrimRight", "TrimPrefix", "TrimSuffix", "TrimFunc",
    "ToLower", "ToUpper", "ToTitle", "Title", "Replace", "ReplaceAll", "Split", "SplitN",
    "SplitAfter", "Fields", "Repeat", "NewReader", "Clone", "Join", "Map",
})
_BUILT_FUNCS = frozenset({("fmt", "Sprintf"), ("fmt", "Sprint"), ("fmt", "Sprintln"), ("strings", "Join")})
_WRITERS = frozenset({"WriteString", "WriteByte", "WriteRune", "Write"})
_BUILTIN_PASS = frozenset({"string", "append"})
_BUILTIN_NONE = frozenset({
    "len", "cap", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32",
    "uint64", "float32", "float64", "bool", "byte", "rune", "new", "make", "panic", "print",
    "println", "copy", "delete", "close", "min", "max", "clear",
})

_FRAMEWORK_NAMES = {"mcp-go": "mcp-go", "go-sdk": "MCP Go SDK"}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


# -- grammar ----------------------------------------------------------------------


def load_parser() -> Any | None:
    """A Go parser, or None when the grammar is absent or this py-tree-sitter
    cannot load it."""
    try:
        import tree_sitter_go
        from tree_sitter import Language, Parser

        return Parser(Language(tree_sitter_go.language()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str = "go") -> Any | None:
    return load_parser()


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR} {version(GRAMMAR)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return _ADD_TOOL_RE.search(text) is not None and _SDK_RE.search(text) is not None


def _simple_type(text: str) -> str:
    """`*mcp.CallToolRequest` -> `CallToolRequest`; `strings.Builder` -> `Builder`."""
    head = text.split("[", 1)[0].strip().lstrip("*&").strip()
    return head.rsplit(".", 1)[-1]


def _import_alias(path: str) -> str:
    """The name a package is used under when the import gives none: its last
    path element, or the one before a `/vN` major-version suffix."""
    parts = [p for p in path.split("/") if p]
    if not parts:
        return ""
    if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]):
        return parts[-2]
    return parts[-1]


# -- syntax -----------------------------------------------------------------------


class GoSyntax(Syntax):
    lang = "Go"
    this_types: frozenset[str] = frozenset()
    functions = frozenset({"function_declaration", "method_declaration"})
    lambdas = frozenset({"func_literal"})
    call_types = frozenset({"call_expression"})

    def call_view(self, node: Any) -> Call | None:
        fn = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        args = named(args_node) if args_node is not None else []
        lambdas = [arg for arg in args if arg.type == "func_literal"]
        if fn is None:
            return None
        if fn.type == "identifier":
            return Call(None, self.text(fn, 128), args, lambdas=lambdas)
        if fn.type == "selector_expression":
            operand, field = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
            if operand is None or field is None:
                return None
            return Call(operand, self.text(field, 128), args, lambdas=lambdas)
        return None

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_expression", "variadic_argument", "literal_element"):
            inner = named(node)
            return inner[0] if inner else None
        if kind in ("unary_expression", "type_assertion_expression", "type_conversion_expression", "slice_expression"):
            return node.child_by_field_name("operand")
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type != "selector_expression":
            return None
        operand, field = node.child_by_field_name("operand"), node.child_by_field_name("field")
        return (operand, self.text(field, 64)) if operand is not None and field is not None else None

    def index(self, node: Any) -> Any | None:
        return node.child_by_field_name("operand") if node.type == "index_expression" else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        if node.type not in ("interpreted_string_literal", "raw_string_literal"):
            return None
        # The text between the delimiters, read from the literal itself: the
        # content node is named differently across the grammar's releases.
        text = self.text(node, 514)
        return [text[1:-1] if len(text) >= 2 else ""]

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        return left, op.type, right

    def choice(self, node: Any) -> list[Any] | None:
        return None

    def collection(self, node: Any) -> list[Any] | None:
        if node.type == "expression_list":
            return named(node)
        if node.type != "composite_literal":
            return None
        body = node.child_by_field_name("body")
        out = []
        for element in named(body) if body is not None else []:
            if element.type == "keyed_element":
                parts = named(element)
                if parts:
                    out.append(parts[-1])
            else:
                out.append(element)
        return out

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind in ("short_var_declaration", "assignment_statement"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return None
            return _pairs(named(left), named(right))
        if kind == "var_spec":
            names = [child for child in named(node) if child.type == "identifier"]
            value = node.child_by_field_name("value")
            if value is None:
                return [(name, None, False) for name in names]
            return _pairs(names, named(value) if value.type == "expression_list" else [value])
        if kind == "range_clause":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return None
            return [(target, right, True) for target in named(left)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_statement":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        return None

    def params(self, fn: Any) -> list[Param]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        out: list[Param] = []
        for decl in named(params):
            if decl.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                continue
            kind = decl.child_by_field_name("type")
            type_text = _simple_type(self.text(kind, 200)) if kind is not None else ""
            names = [child for child in named(decl) if child.type == "identifier"]
            if not names:
                out.append(Param("", type_text, ()))
            out.extend(Param(self.text(name, 128), type_text, ()) for name in names)
        return out

    def condition(self, node: Any) -> Any | None:
        return node.child_by_field_name("condition") if node.type == "if_statement" else None

    def target_names(self, target: Any) -> list[str]:
        if target is None:
            return []
        name = self.ident(target)
        if name is not None:
            return [name]
        if target.type == "expression_list":
            return [n for n in (self.ident(child) for child in named(target)) if n is not None]
        return []

    def method_name(self, node: Any) -> str | None:
        if node.type not in self.functions:
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        return None

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "import_spec":
            return None
        path_node = node.child_by_field_name("path")
        if path_node is None:
            return None
        path = self.text(path_node, 300).strip('"`')
        alias_node = node.child_by_field_name("name")
        alias = self.text(alias_node, 128) if alias_node is not None else _import_alias(path)
        if alias in ("_", "."):
            return None
        return [(alias, path)]

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        kind = node.type
        if kind == "var_spec":
            names = [child for child in named(node) if child.type == "identifier"]
            type_node = node.child_by_field_name("type")
            value = node.child_by_field_name("value")
            first = named(value)[0] if value is not None and named(value) else None
            type_text = self.text(type_node, 200) if type_node is not None else ""
            return [(self.text(name, 128), type_text, first) for name in names]
        if kind == "short_var_declaration":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return None
            values = named(right)
            return [
                (self.text(name, 128), "", values[min(i, len(values) - 1)] if values else None)
                for i, name in enumerate(named(left)) if name.type == "identifier"
            ]
        if kind in ("field_declaration", "parameter_declaration"):
            type_node = node.child_by_field_name("type")
            type_text = self.text(type_node, 200) if type_node is not None else ""
            return [
                (self.text(child, 128), type_text, None)
                for child in named(node) if child.type in ("field_identifier", "identifier")
            ]
        return None


def _pairs(targets: list[Any], values: list[Any]) -> list[tuple[Any, Any | None, bool]]:
    """`a, b := f()` binds both names to the one call; `a, b := x, y` pairs them."""
    if len(values) == 1:
        return [(target, values[0], False) for target in targets]
    return [(target, value, False) for target, value in zip(targets, values)]


# -- the Go sinks -------------------------------------------------------------------


class GoFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-GO-001",
        PATH: "AAK-TAINT-GO-003",
        HTTP: "AAK-TAINT-GO-004",
        SQL: "AAK-TAINT-GO-005",
    }

    def kind(self, type_text: str, value_text: str) -> str | None:
        both = f"{type_text} {value_text}"
        if "http.Client" in both or "http.DefaultClient" in value_text:
            return "httpclient"
        if "strings.Builder" in both or "bytes.Buffer" in both:
            return "builder"
        return None

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        mark3labs = file.imports_from((_MARK3LABS,))
        go_sdk = file.imports_from((_GO_SDK,))
        if not (mark3labs or go_sdk):
            return
        for node in file.calls:
            call = syn.call(node)
            if call is None or call.name != "AddTool" or call.receiver is None:
                continue
            line = int(node.start_point[0]) + 1
            package = _package(file, syn, call)
            if package is not None:
                # `mcp.AddTool(server, tool, handler)`: the go-sdk's typed form.
                if package.startswith(_GO_SDK) and len(call.args) == 3:
                    self._handler(file, call.args[2], [None, (_PARAMS,), ()], "go-sdk", "mcp.AddTool",
                                  _tool_name(syn, call.args[1]), line)
                continue
            if len(call.args) != 2:
                continue
            handler, tool = call.args[1], _tool_name(syn, call.args[0])
            if mark3labs:
                inner = syn.unwrap(handler)
                wrapped = syn.call(inner) if inner is not None else None
                if wrapped is not None and wrapped.name in _TYPED_WRAPPERS and wrapped.args:
                    self._handler(file, wrapped.args[0], [None, _MCPGO_ROOTS, ()], "mcp-go", "AddTool", tool, line)
                else:
                    self._handler(file, handler, [None, _MCPGO_ROOTS], "mcp-go", "AddTool", tool, line)
            else:
                self._handler(file, handler, [None, (_PARAMS,)], "go-sdk", "Server.AddTool", tool, line)

    def _handler(
        self, file: File, arg: Any, seeds: list[tuple[tuple[str, ...], ...] | None],
        framework: str, shape: str, tool: str | None, line: int,
    ) -> None:
        """The handler a registration names: a function literal, or a function
        (`handle`) or method (`h.handle`) the file declares."""
        syn = file.syntax
        node = syn.unwrap(arg)
        # Past the registration cap nothing more is added, so nothing more is
        # looked up: a file declaring the same method name on many types and
        # registering each would otherwise list them all per registration.
        if node is None or file.registrations >= MAX_ENTRY_POINTS:
            return
        if node.type == "func_literal":
            fns, kind = [node], "func_literal"
        elif node.type == "identifier":
            fns, kind = file.methods.get(syn.text(node, 128), []), "function_declaration"
        elif node.type == "selector_expression":
            field = node.child_by_field_name("field")
            fns, kind = file.methods.get(syn.text(field, 128) if field is not None else "", []), "method_declaration"
        else:
            return
        for fn in fns:
            if file.registrations >= MAX_ENTRY_POINTS:
                return
            if fn.type != kind:
                continue
            count = len(syn.params(fn))
            aligned = (seeds + [None] * count)[:count]
            file.add(Entry(fn, aligned, EntryPoint(framework, shape, tool, line)))

    # -- containment checks ---------------------------------------------------------

    def prebind(self, unit: Unit, target: Any, value: Any) -> None:
        """`clean := filepath.Clean(p)` (or `Join`, `Abs`, `EvalSymlinks`) holds a
        normalised path; `rel, err := filepath.Rel(root, full)` relates `rel` to
        `full`, so a check on `rel` guards `full`."""
        syn = unit.syntax
        inner = syn.unwrap(value)
        call = syn.call(inner) if inner is not None else None
        if call is None or _package(unit.file, syn, call) != "path/filepath":
            return
        names = syn.target_names(target)
        if call.name in _PATH_NORMALISING:
            unit._normalised.update(names)
        elif call.name == "Rel" and len(call.args) == 2:
            full = syn.ident(syn.unwrap(call.args[1]))
            if full is not None:
                related = unit.state.setdefault("rel", {})
                for name in names:
                    related[name] = full

    def checked(self, unit: Unit, call: Call) -> list[str] | None:
        syn = unit.syntax
        package = _package(unit.file, syn, call)
        related: dict[str, str] = unit.state.get("rel", {})
        if package == "path/filepath" and call.name == "IsLocal" and call.args:
            name = syn.ident(syn.unwrap(call.args[0]))
            if name is None:
                return []
            return [name, related[name]] if name in related else [name]
        if package == "strings" and call.name == "HasPrefix" and len(call.args) == 2:
            first = syn.unwrap(call.args[0])
            name = syn.ident(first)
            if name is not None:
                if name in related and (syn.literal(call.args[1]) or "").startswith(".."):
                    return [related[name]]
                return [name] if name in unit._normalised else []
            inner = syn.call(first) if first is not None else None
            if (inner is not None and inner.name in ("Clean", "Abs", "EvalSymlinks") and inner.args
                    and _package(unit.file, syn, inner) == "path/filepath"):
                found = syn.ident(syn.unwrap(inner.args[0]))
                return [found] if found is not None else []
            return []
        if CONTAINMENT_NAME_RE.search(call.name):
            return [n for n in (syn.ident(syn.unwrap(arg)) for arg in call.args) if n is not None]
        return []

    def assigned(self, unit: Unit, target: Any, value: Any) -> None:
        """`q += part` builds a string as `q = q + part` does."""
        holder = value.parent
        statement = holder.parent if holder is not None and holder.type == "expression_list" else holder
        if statement is None or statement.type != "assignment_statement":
            return
        operator = statement.child_by_field_name("operator")
        name = unit.syntax.ident(unit.syntax.unwrap(target))
        if operator is not None and operator.type == "+=" and name is not None:
            unit.built.add(unit.graph.name(name))

    # -- sinks, sanitizers and pass-throughs --------------------------------------

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        syn = unit.syntax
        package = _package(unit.file, syn, call)
        if package is not None:
            return self._package_call(unit, node, call, package)
        if call.receiver is None:
            if call.name in _BUILTIN_PASS:
                unit.pass_through(node, call.args)
                return True
            return call.name in _BUILTIN_NONE
        if call.name in _MCPGO_GETTERS and unit._rooted(node, call.receiver, call.name):
            if call.name == "BindArguments" and call.args:
                unit.bind(syn.unwrap(call.args[0]), unit.v(node))
                unit._val.pop(node.id, None)
            return True
        return self._method(unit, node, call)

    def _method(self, unit: Unit, node: Any, call: Call) -> bool:
        syn = unit.syntax
        name, args = call.name, call.args
        if name in _SQL_METHODS and unit.file.imports_from(("database/sql",)):
            index = _SQL_METHODS[name]
            if len(args) > index:
                unit.add_sink(node, SQL, f".{name}", args[index:index + 1], need=BUILT)
            return True
        if name in _CLIENT_METHODS and args and self._is_client(unit, call.receiver):
            unit.add_sink(node, HTTP, f"http.Client.{name}", args[:1])
            return True
        if name in _WRITERS and args:
            # `sb.WriteString(part)`: the builder now holds a string built from it.
            base = unit.base_name(call.receiver)
            if base is not None:
                for arg in args:
                    unit.bind_name(base, unit.v(arg))
                unit.built.add(unit.graph.name(base))
            return True
        if name == "Decode" and args:
            # `json.NewDecoder(r).Decode(&v)`: `v` now holds what the reader held.
            unit.bind(syn.unwrap(args[0]), unit.v(call.receiver))
            return True
        return False

    def _is_client(self, unit: Unit, receiver: Any) -> bool:
        syn = unit.syntax
        node = syn.unwrap(receiver)
        if node is None:
            return False
        if syn.dotted(node) == "http.DefaultClient":
            return True
        name = syn.ident(node)
        if name is None:
            member = syn.member(node)
            name = member[1] if member is not None else None
        return name is not None and unit.file.kinds.get(name) == "httpclient"

    def _package_call(self, unit: Unit, node: Any, call: Call, package: str) -> bool:
        name, args = call.name, call.args
        if package == "os/exec" and name in ("Command", "CommandContext"):
            self._command(unit, node, args[1:] if name == "CommandContext" else args, f"exec.{name}")
            return True
        count = _FILE_SINKS.get((package, name))
        if count is not None:
            unit.add_sink(node, PATH, f"{_import_alias(package)}.{name}", args[:count])
            return True
        if package == "net/http":
            index = _HTTP_FUNCS.get(name)
            if index is not None and len(args) > index:
                unit.add_sink(node, HTTP, f"http.{name}", args[index:index + 1])
            return True
        if package in ("path/filepath", "path"):
            if name == "Base":
                unit.pass_through(node, args[:1], ALL & ~PATH)
            elif name == "Rel" and len(args) == 2:
                unit.path_through(node, args[1:])
            elif name in _PATH_PASS:
                unit.path_through(node, args)
            return True
        if (package, name) in _BUILT_FUNCS:
            self._format(unit, node, args) if name == "Sprintf" else self._built(unit, node, args)
            return True
        if package == "fmt" and name in ("Fprintf", "Fprint", "Fprintln") and args:
            base = unit.base_name(args[0])
            if base is not None:
                for arg in args[1:]:
                    unit.bind_name(base, unit.v(arg))
                unit.built.add(unit.graph.name(base))
            return True
        if package == "strings" and name in _STRINGS_PASS:
            unit.pass_through(node, args)
            return True
        if (package == "bytes" and name in ("NewBufferString", "NewBuffer", "NewReader")) or (
            package == "net/url" and name in ("Parse", "ParseRequestURI", "JoinPath")
        ) or (package == "strconv" and name == "Quote") or (
            package == "encoding/json" and name in ("Marshal", "MarshalIndent", "NewDecoder")
        ):
            unit.pass_through(node, args)
            return True
        if package == "encoding/json" and name == "Unmarshal" and len(args) == 2:
            unit.bind(unit.syntax.unwrap(args[1]), unit.v(args[0]))
            return True
        # Any other package function returns nothing the engine follows.
        return True

    def _built(self, unit: Unit, node: Any, args: list[Any]) -> None:
        vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
        if vertex is not None:
            unit.built.add(vertex)

    def _format(self, unit: Unit, node: Any, args: list[Any]) -> None:
        """`fmt.Sprintf(format, ...)`: built from every argument; one placed after
        a fixed `scheme://host/` in the format only chooses the path."""
        if not args:
            return
        fmt = unit.string_desc(args[0])
        head = fmt.split("%", 1)[0]
        fixed = bool(FIXED_HOST_RE.match(head + "\x00")) and "%" in fmt
        parts = [(unit.v(args[0]), ALL)] + [(unit.v(arg), ALL & ~HTTP if fixed else ALL) for arg in args[1:]]
        vertex = unit.join(node, parts, new=True)
        if vertex is not None:
            unit.built.add(vertex)

    def _command(self, unit: Unit, node: Any, args: list[Any], label: str) -> None:
        """The program when it is not a literal, and the arguments after a
        shell's `-c` when it is a shell."""
        syn = unit.syntax
        if not args:
            return
        program = syn.literal(args[0])
        dangerous: list[Any] = []
        if program is None:
            dangerous.append(args[0])
        elif program in _SHELLS:
            for index, arg in enumerate(args[1:], 1):
                if syn.literal(arg) in _SHELL_FLAGS:
                    dangerous.extend(args[index + 1:])
                    break
        unit.add_sink(node, SHELL, label, dangerous)


def _package(file: File, syn: Syntax, call: Call) -> str | None:
    """The import path of the package a call is qualified with (`os/exec` for
    `exec.Command`), or None for a call on a value or a bare call."""
    receiver = call.receiver
    if receiver is None or receiver.type != "identifier":
        return None
    return file.imports.get(syn.text(receiver, 128))


def _tool_name(syn: Syntax, arg: Any) -> str | None:
    """`mcp.NewTool("name", ...)` or `&mcp.Tool{Name: "name"}`; None for a variable."""
    node = syn.unwrap(arg)
    if node is None:
        return None
    call = syn.call(node)
    if call is not None:
        return syn.literal(call.args[0], 80) if call.name == "NewTool" and call.args else None
    if node.type == "composite_literal":
        body = node.child_by_field_name("body")
        for element in named(body) if body is not None else []:
            parts = named(element) if element.type == "keyed_element" else []
            if len(parts) == 2 and syn.text(parts[0], 16).strip() == "Name":
                return syn.literal(parts[1], 80)
    return None


FAMILY = GoFamily()
SYNTAX = GoSyntax
