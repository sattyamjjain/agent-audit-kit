"""Rust adapter for the taint engine.

Sources are the arguments of an rmcp tool handler:

  rmcp `#[tool]`       a method carrying `#[tool]` or `#[tool(...)]` (the
                       `#[tool_router]` form, and the older `#[tool(tool_box)]`
                       one), in a file that imports `rmcp`: the names bound by
                       a `Parameters(...)` / `Parameters<T>` parameter, and the
                       older `#[tool(param)]` and `#[tool(aggr)]` parameters
  rmcp ServerHandler   `call_tool(&self, request, context)` in an
                       `impl ServerHandler for ...`: `request.arguments`

A file is parsed only when it holds `#[tool`, `tool_router`, `ServerHandler`
or `rmcp::`.

Sinks, under the AAK-TAINT family's ids: 001 `Command::new` (std, tokio) given
the argument as its program, the script a shell named as the program (`sh`,
`bash` and the rest, cmd, PowerShell, or one `env` runs) is given in a `.arg`
or `.args` (`_argv_item`), on the builder chain or on a variable holding it,
and `libc::system` / `libc::popen`; 003 `std::fs` and
`tokio::fs` reads, writes, creates, removes, copies and renames, `File::open`
and `File::create`, and `OpenOptions`'s `open`, through `Path::new`, `PathBuf`
and `join`, unless a `starts_with` check on a `canonicalize`d path guards the
name in an `if` condition earlier in the block; 004 `reqwest::get` and a
reqwest `Client`'s `get`, `post`, `put`, `patch`, `delete`, `head` and
`request`, with the fixed-host rule; 005 a query built by `format!`, `+` or
`push_str` reaching `sqlx::query` (and `query_as`, `query_scalar`) or a
`.execute`, `.query`, `.query_row` or `.prepare` call (rusqlite,
tokio-postgres), and a `query!`, `query_as!` or `sql!` macro holding a
`format!`. No `unsafe` block is a sink: it says nothing about where a tool's
input goes.
"""

from __future__ import annotations

import functools
import re
from typing import Any, NamedTuple

from ._clike import (
    BUILT,
    DESC_CAP,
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
from ._core import ALL, HTTP, PATH, SHELL, SQL, EntryPoint

GRAMMAR = "tree-sitter-rust"

MARKER_RE = re.compile(r"#\[\s*(?:rmcp\s*::\s*)?tool\b|\btool_router\b|\bServerHandler\b|\brmcp::")
_TOOL_ATTR_RE = re.compile(r"(?:rmcp\s*::\s*)?tool\s*(?:\(|$)")
_TOOL_NAME_RE = re.compile(r'\bname\s*=\s*"([^"\n]{1,80})"')
_INPUT_ANNOTATIONS = frozenset({"tool(param)", "tool(aggr)"})

# The programs whose arguments a shell runs, by the name a path ends in, in
# lower case, without `.exe` (`_shell_kind`), and how each reads them
# (`_argv_item`). The POSIX shells' option rules are the TypeScript arm's
# (`_ts._Unit._posix_script`); cmd's and PowerShell's flags are the TypeScript arm's
# and the ones this arm read before it read options (`-c`, `-Command` and
# `-EncodedCommand` given to cmd, `/c` given to PowerShell), in any case.
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_POSIX_SCRIPT_FLAG_RE = re.compile(r"-[A-Za-z]*c[A-Za-z]*\Z")
_POSIX_VALUE_OPTIONS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_SWITCH_SHELLS = {
    "cmd": (frozenset({"/c", "/k", "-c", "-command", "-encodedcommand"}), frozenset()),
    "pwsh": (frozenset({"-command", "-c", "-encodedcommand", "-e", "-ec", "/c"}), frozenset({"-file", "-f"})),
}
_SHELL_NAMES = {
    **{name: "posix" for name in _POSIX_SHELLS},
    "cmd": "cmd", "powershell": "pwsh", "pwsh": "pwsh", "env": "env",
}
# env's options that take the next argument as their value (GNU's `-u`, `-C`
# and `-S`, BSD's `-P`, `-L` and `-U`).
_ENV_VALUE_OPTIONS = frozenset({"-u", "-C", "-S", "-P", "-L", "-U", "--unset", "--chdir", "--split-string"})
# What a program env runs that is not one of these shells is read as this arm
# read every shell before it read options: every non-literal after one of these.
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-Command", "-command", "-EncodedCommand"})
_SHELL_FLAG_CAP = 64
# A POSIX script written as a literal may run the operands after it (`eval "$1"`)
# unless it reads none of them, or is only commands that take data, each
# operand it reads a whole double-quoted argument of one, never straight after
# an option (`git log "$1"`; `_runs_operands`). A literal is read up to
# `_SCRIPT_CAP` characters, so a script that long may run them.
_SCRIPT_CAP = 512
_RUST_ESCAPE_RE = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|\n\s*|.)", re.S)
_RUST_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}
_POSITIONAL_RE = re.compile(r"\$(?:[0-9@*]|\{[#!]?[0-9@*])")
_QUOTED_POSITIONAL_RE = re.compile(r'"\$(?:[0-9@*]|\{[0-9@*]\})"\Z')
# `getopts`, and `for NAME` without `in`, read the operands with no `$1` written.
_IMPLICIT_OPERANDS_RE = re.compile(r"(?<![\w-])(?:getopts|for)(?![\w-])")
# A pipe, a redirection, a substitution or an assignment can carry an operand to
# where it runs (`echo "$1" | sh`, `x=$(echo "$1")`).
_CARRIES_RE = re.compile(r"[|<>`=]|\$\(")
_SCRIPT_SPLIT_RE = re.compile(r"[;&\n(){}]")
_DATA_COMMANDS = frozenset({
    "git", "echo", "printf", "cat", "ls", "grep", "test", "[", "mkdir", "rm", "cp", "mv",
    "touch", "head", "tail", "wc",
})
_PROCESS_COMMAND = frozenset({
    "Command", "std::process::Command", "tokio::process::Command", "async_process::Command",
    "smol::process::Command",
})
# `std::process::Command` builder methods that return the builder.
_COMMAND_BUILDERS = frozenset({
    "env", "envs", "env_remove", "env_clear", "current_dir", "stdin", "stdout", "stderr",
    "kill_on_drop", "uid", "gid", "process_group", "creation_flags", "arg0",
})

_FS_MODULES = frozenset({"fs", "std::fs", "tokio::fs", "async_std::fs"})
_FS_ONE = frozenset({
    "read", "read_to_string", "write", "remove_file", "remove_dir", "remove_dir_all",
    "create_dir", "create_dir_all", "set_permissions", "File::open", "File::create",
    "File::create_new",
})
_FS_TWO = frozenset({"copy", "rename", "hard_link"})
_OPEN_ROOTS = frozenset({"OpenOptions::new", "File::options"})

_CLIENT_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head"})
_HTTP_FUNCS = frozenset({"reqwest::get", "reqwest::blocking::get"})
_SQLX_FUNCS = frozenset({"query", "query_as", "query_scalar", "query_with", "query_as_with", "query_scalar_with"})
_SQL_METHODS = frozenset({
    "execute", "query", "query_row", "prepare", "prepare_cached", "execute_batch", "batch_execute",
    "query_one", "query_opt", "simple_query",
})
_SQL_MACROS = frozenset({"query", "query_as", "query_scalar", "sql", "query_unchecked", "query_as_unchecked"})

_PASS_ASSOC = frozenset({
    ("String", "from"), ("String", "from_utf8"), ("String", "from_utf8_lossy"), ("str", "from_utf8"),
    ("CString", "new"), ("OsString", "from"), ("OsStr", "new"), ("Path", "new"), ("PathBuf", "from"),
    ("Url", "parse"), ("Box", "new"), ("Arc", "new"), ("Rc", "new"), ("Cow", "from"),
    ("serde_json", "from_value"), ("serde_json", "from_str"), ("serde_json", "from_slice"),
    ("serde_json", "to_string"), ("serde_json", "to_value"), ("fs", "canonicalize"),
})
_PASS_BARE = frozenset({"Some", "Ok", "Err"})
_NON_CARRY = frozenset({
    "len", "is_empty", "is_some", "is_none", "is_ok", "is_err", "contains", "contains_key",
    "starts_with", "ends_with", "eq", "ne", "cmp", "partial_cmp", "count", "exists", "is_file",
    "is_dir", "is_absolute", "is_relative", "is_ascii",
})
_CLEARS_PATH = frozenset({"file_name", "file_stem", "extension"})
_NUMBERS = re.compile(r"^\s*(?:[iu](?:8|16|32|64|128|size)|f32|f64|bool|char)\s*$")
_CARRY_ARGS = frozenset({"join", "replace", "replacen", "with_file_name", "with_extension", "chain"})
_MUTATORS = frozenset({"push_str", "push", "extend", "insert_str", "extend_from_slice"})
_STRING_MUTATORS = frozenset({"push_str", "insert_str"})
_SAME_TEXT = frozenset({"to_string", "to_owned", "into", "clone", "as_str", "as_ref"})
_STATEMENTS = frozenset({
    "expression_statement", "let_declaration", "empty_statement", "attribute_item", "macro_definition",
    "function_item", "struct_item", "enum_item", "impl_item", "use_declaration", "const_item", "static_item",
})
_INLINE_CAPTURE_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)(?::[^{}]*)?\}")

_FRAMEWORK_NAMES = {"rmcp": "rmcp"}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


# -- grammar ----------------------------------------------------------------------


def load_parser() -> Any | None:
    """A Rust parser, or None when the grammar is absent or this py-tree-sitter
    cannot load it."""
    try:
        import tree_sitter_rust
        from tree_sitter import Language, Parser

        return Parser(Language(tree_sitter_rust.language()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str = "rust") -> Any | None:
    return load_parser()


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR} {version(GRAMMAR)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


def _generic_base(text: str) -> str:
    """`Parameters<Args>` -> `Parameters`; `rmcp::handler::server::wrapper::Parameters<T>` too."""
    return text.split("<", 1)[0].strip().lstrip("&").strip().rsplit("::", 1)[-1]


# -- syntax -----------------------------------------------------------------------


class RustSyntax(Syntax):
    lang = "Rust"
    this_types = frozenset({"self"})
    functions = frozenset({"function_item"})
    lambdas = frozenset({"closure_expression"})
    call_types = frozenset({"call_expression", "macro_invocation"})
    transparent = frozenset({"expression_statement"})

    def call_view(self, node: Any) -> Call | None:
        if node.type == "macro_invocation":
            macro = node.child_by_field_name("macro")
            if macro is None:
                return None
            return Call(None, self.text(macro, 128).rsplit("::", 1)[-1].strip() + "!", [])
        fn = _callee(node)
        args_node = node.child_by_field_name("arguments")
        args = named(args_node) if args_node is not None else []
        args = [arg for arg in args if arg.type != "attribute_item"]
        lambdas = [arg for arg in args if arg.type == "closure_expression"]
        if fn is None:
            return None
        if fn.type == "identifier":
            return Call(None, self.text(fn, 128), args, lambdas=lambdas)
        if fn.type == "field_expression":
            value, field = fn.child_by_field_name("value"), fn.child_by_field_name("field")
            if value is None or field is None:
                return None
            return Call(value, self.text(field, 128), args, lambdas=lambdas)
        if fn.type == "scoped_identifier":
            path, name = fn.child_by_field_name("path"), fn.child_by_field_name("name")
            if name is None:
                return None
            if path is not None and self.text(path, 8) == "Self":
                # `Self::helper(x)`: a function of the type this impl is for.
                return Call(None, self.text(name, 128), args, lambdas=lambdas)
            return Call(path, self.text(name, 128), args, lambdas=lambdas)
        return None

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_expression", "try_expression", "await_expression", "unary_expression"):
            inner = named(node)
            return inner[0] if inner else None
        if kind in ("reference_expression", "type_cast_expression"):
            return node.child_by_field_name("value")
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type == "field_expression":
            value, field = node.child_by_field_name("value"), node.child_by_field_name("field")
            return (value, self.text(field, 64)) if value is not None and field is not None else None
        if node.type == "scoped_identifier":
            path, name = node.child_by_field_name("path"), node.child_by_field_name("name")
            return (path, self.text(name, 64)) if path is not None and name is not None else None
        return None

    def index(self, node: Any) -> Any | None:
        if node.type != "index_expression":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        if node.type not in ("string_literal", "raw_string_literal"):
            return None
        return ["".join(
            self.text(child, 512) for child in node.children if child.type in ("string_content", "escape_sequence")
        )]

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        return left, op.type, right

    def choice(self, node: Any) -> list[Any] | None:
        if node.type == "if_expression":
            out = []
            consequence = node.child_by_field_name("consequence")
            tail = _tail(consequence) if consequence is not None else None
            if tail is not None:
                out.append(tail)
            alternative = node.child_by_field_name("alternative")
            for branch in named(alternative) if alternative is not None else []:
                found = _tail(branch) if branch.type == "block" else branch
                if found is not None:
                    out.append(found)
            return out
        if node.type == "match_expression":
            body = node.child_by_field_name("body")
            arms = [arm.child_by_field_name("value") for arm in named(body)] if body is not None else []
            return [arm for arm in arms if arm is not None]
        return None

    def collection(self, node: Any) -> list[Any] | None:
        if node.type in ("array_expression", "tuple_expression"):
            return named(node)
        if node.type == "struct_expression":
            body = node.child_by_field_name("body")
            out = []
            for item in named(body) if body is not None else []:
                if item.type == "field_initializer":
                    value = item.child_by_field_name("value")
                    if value is not None:
                        out.append(value)
                elif item.type == "shorthand_field_initializer":
                    out.extend(named(item))
            return out
        return None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind in ("let_declaration", "let_condition"):
            return [(node.child_by_field_name("pattern"), node.child_by_field_name("value"), False)]
        if kind in ("assignment_expression", "compound_assignment_expr"):
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "for_expression":
            return [(node.child_by_field_name("pattern"), node.child_by_field_name("value"), True)]
        if kind == "match_arm":
            # `match x { Ok(v) => ... }`: the arm's pattern binds from what is matched.
            block = node.parent
            matched = block.parent if block is not None else None
            if matched is not None and matched.type == "match_expression":
                return [(node.child_by_field_name("pattern"), matched.child_by_field_name("value"), False)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_expression":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        body = fn.child_by_field_name("body")
        if body is None:
            return None
        return _tail(body) if body.type == "block" else body

    def params(self, fn: Any) -> list[Param]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        if fn.type == "closure_expression":
            out = []
            for child in named(params):
                pattern = child.child_by_field_name("pattern") if child.type == "parameter" else child
                names = self.target_names(pattern)
                out.append(Param(names[0] if names else "", "", ()))
            return out
        out = []
        pending: list[str] = []
        for child in named(params):
            if child.type == "attribute_item":
                pending.append(re.sub(r"\s+", "", self.text(named(child)[0], 120)) if named(child) else "")
                continue
            if child.type != "parameter":
                pending = []
                continue
            kind = child.child_by_field_name("type")
            type_text = self.text(kind, 200) if kind is not None else ""
            names = self.target_names(child.child_by_field_name("pattern"))
            # One parameter per name a pattern binds: `Parameters(Args { cmd, path })`
            # binds two, and each is the tool's input.
            out.extend(Param(name, type_text, tuple(pending)) for name in names or [""])
            pending = []
        return out

    def condition(self, node: Any) -> Any | None:
        return node.child_by_field_name("condition") if node.type == "if_expression" else None

    def target_names(self, target: Any) -> list[str]:
        """Every name a pattern binds, read without recursion."""
        if target is None:
            return []
        out: list[str] = []
        stack = [target]
        steps = 0
        while stack and steps < 512:
            node = stack.pop()
            steps += 1
            kind = node.type
            if kind in ("identifier", "shorthand_field_identifier"):
                out.append(self.text(node, 128))
                continue
            if kind == "field_pattern":
                pattern = node.child_by_field_name("pattern")
                name = node.child_by_field_name("name")
                if pattern is not None:
                    stack.append(pattern)
                elif name is not None:
                    out.append(self.text(name, 128))
                continue
            if kind in ("tuple_struct_pattern", "struct_pattern"):
                skip = node.child_by_field_name("type")
                children = [c for c in named(node) if skip is None or c.id != skip.id]
            elif kind in ("tuple_pattern", "mut_pattern", "ref_pattern", "reference_pattern", "slice_pattern",
                          "captured_pattern", "or_pattern", "match_pattern"):
                children = named(node)
            else:
                continue
            stack.extend(reversed(children))
        return out

    def method_name(self, node: Any) -> str | None:
        if node.type != "function_item":
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        if node.type in ("struct_item", "enum_item", "union_item", "trait_item"):
            name = node.child_by_field_name("name")
            return self.text(name, 128) if name is not None else None
        if node.type == "impl_item":
            kind = node.child_by_field_name("type")
            return _generic_base(self.text(kind, 200)) if kind is not None else None
        return None

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "use_declaration":
            return None
        argument = node.child_by_field_name("argument")
        if argument is None:
            return None
        out: list[tuple[str, str]] = []
        stack: list[tuple[Any, str]] = [(argument, "")]
        steps = 0
        while stack and steps < 512:
            item, prefix = stack.pop()
            steps += 1
            kind = item.type
            if kind in ("identifier", "scoped_identifier", "self", "crate", "super"):
                path = prefix + self.text(item, 300).replace(" ", "")
                out.append((path.rsplit("::", 1)[-1], path))
            elif kind == "use_as_clause":
                path_node, alias = item.child_by_field_name("path"), item.child_by_field_name("alias")
                if path_node is not None and alias is not None:
                    out.append((self.text(alias, 128), prefix + self.text(path_node, 300).replace(" ", "")))
            elif kind == "scoped_use_list":
                path_node, items = item.child_by_field_name("path"), item.child_by_field_name("list")
                head = prefix + (self.text(path_node, 300).replace(" ", "") + "::" if path_node is not None else "")
                if items is not None:
                    stack.extend((child, head) for child in reversed(named(items)))
            elif kind == "use_list":
                stack.extend((child, prefix) for child in reversed(named(item)))
            elif kind == "use_wildcard":
                out.append(("*", prefix + self.text(item, 300).replace(" ", "").rstrip("*").rstrip(":")))
        return out

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        kind = node.type
        if kind in ("let_declaration", "parameter"):
            pattern = node.child_by_field_name("pattern")
            if pattern is None or pattern.type != "identifier":
                return None
            type_node = node.child_by_field_name("type")
            value = node.child_by_field_name("value") if kind == "let_declaration" else None
            return [(self.text(pattern, 128), self.text(type_node, 200) if type_node is not None else "", value)]
        if kind == "field_declaration":
            name, type_node = node.child_by_field_name("name"), node.child_by_field_name("type")
            if name is None:
                return None
            return [(self.text(name, 128), self.text(type_node, 200) if type_node is not None else "", None)]
        return None


def _callee(node: Any) -> Any | None:
    """A call's function, through turbofish (`query_as::<_, T>(...)`)."""
    fn = node.child_by_field_name("function")
    for _ in range(4):
        if fn is None or fn.type != "generic_function":
            break
        fn = fn.child_by_field_name("function")
    return fn


def _tail(block: Any) -> Any | None:
    """The value a block ends in, when it ends in an expression."""
    parts = named(block)
    if not parts or parts[-1].type in _STATEMENTS:
        return None
    return parts[-1]


# -- the Rust sinks -----------------------------------------------------------------


class RustFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-001",
        PATH: "AAK-TAINT-003",
        HTTP: "AAK-TAINT-004",
        SQL: "AAK-TAINT-005",
    }
    normalising = frozenset({"canonicalize"})
    starts_with = frozenset({"starts_with"})

    def kind(self, type_text: str, value_text: str) -> str | None:
        if re.search(r"\bClient\b", type_text) or re.search(r"\bClient\s*::\s*(?:new|builder)\b", value_text):
            return "client"
        return None

    def prebind(self, unit: Unit, target: Any, value: Any) -> None:
        """A name bound from a `canonicalize` call, directly or through a `match`
        on its result, holds a normalised path."""
        node = unit.syntax.unwrap(value)
        if node is not None and node.type == "match_expression":
            node = node.child_by_field_name("value")
        if node is not None and unit._normalises(node):
            unit._normalised.update(unit.syntax.target_names(target))

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        rmcp = file.imports_from(("rmcp::",)) or b"rmcp::" in file.src
        if not rmcp:
            return
        for fns in file.methods.values():
            for fn in fns:
                line = int(fn.start_point[0]) + 1
                attribute = next((a for a in _attributes(syn, fn) if _TOOL_ATTR_RE.match(a)), None)
                if attribute is not None:
                    params = syn.params(fn)
                    seeds: list[tuple[tuple[str, ...], ...] | None] = [
                        () if _generic_base(p.type) == "Parameters" or set(p.annotations) & _INPUT_ANNOTATIONS else None
                        for p in params
                    ]
                    found = _TOOL_NAME_RE.search(attribute)
                    tool = found.group(1) if found else syn.method_name(fn)
                    file.add(Entry(fn, seeds, EntryPoint("rmcp", "#[tool]", tool, line)))
                elif syn.method_name(fn) == "call_tool" and _in_server_handler(syn, fn):
                    params = syn.params(fn)
                    if params:
                        rooted: list[tuple[tuple[str, ...], ...] | None] = [(("arguments",),)] + [None] * (len(params) - 1)
                        file.add(Entry(fn, rooted, EntryPoint("rmcp", "ServerHandler::call_tool", None, line)))

    # -- sinks, sanitizers and pass-throughs --------------------------------------

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        if call.name.endswith("!"):
            self._macro(unit, node, call.name[:-1])
            return True
        fn = _callee(node)
        scoped = fn is not None and fn.type == "scoped_identifier"
        path = _path(unit, call, scoped)
        if path is not None:
            return self._path_call(unit, node, call, path)
        return self._method(unit, node, call)

    def _path_call(self, unit: Unit, node: Any, call: Call, path: str) -> bool:
        segs = path.split("::")
        last = segs[-1]
        owner = "::".join(segs[:-1])
        tail = f"{segs[-2]}::{last}" if len(segs) > 1 else last
        args = call.args
        if last == "new" and owner in _PROCESS_COMMAND:
            program = unit.syntax.literal(args[0]) if args else None
            if args and program is None:
                unit.add_sink(node, SHELL, "Command::new", args[:1])
            _chains(unit)[node.id] = (_Argv(_shell_kind(program)), ("program", program))
            return True
        if owner == "libc" and last in ("system", "popen"):
            unit.add_sink(node, SHELL, f"libc::{last}", args[:1])
            return True
        if owner in _FS_MODULES and last in _FS_TWO:
            unit.add_sink(node, PATH, f"fs::{last}", args[:2])
            return True
        if (owner in _FS_MODULES and last in _FS_ONE) or (
            tail in _FS_ONE and "::".join(segs[:-2]) in ("", *_FS_MODULES)
        ):
            unit.add_sink(node, PATH, tail if tail.startswith("File::") else f"fs::{last}", args[:1])
            return True
        if path in _HTTP_FUNCS:
            unit.add_sink(node, HTTP, path, args[:1])
            return True
        if segs[0] == "sqlx" and last in _SQLX_FUNCS:
            unit.add_sink(node, SQL, f"sqlx::{last}", args[:1], need=BUILT)
            return True
        if (len(segs) > 1 and (segs[-2], last) in _PASS_ASSOC) or (len(segs) == 1 and last in _PASS_BARE):
            unit.path_through(node, args)
            if args and (segs[-2:] == ["String", "from"]):
                unit._desc[node.id] = unit.desc(unit.syntax.unwrap(args[0]))
            return True
        if tail in _OPEN_ROOTS:
            _chains(unit)[node.id] = (_NOT_SHELL, ("open", None))
        return False

    def _method(self, unit: Unit, node: Any, call: Call) -> bool:
        syn = unit.syntax
        name, args, receiver = call.name, call.args, call.receiver
        chains = _chains(unit)
        inner = syn.unwrap(receiver)
        base = chains.get(inner.id) if inner is not None else None
        if name in ("arg", "args"):
            self._command_arg(unit, node, call, base)
            return True
        if name in _COMMAND_BUILDERS and base is not None:
            chains[node.id] = base
            return False
        if base is not None and base[1][0] == "open":
            chains[node.id] = base
            if name == "open" and args:
                unit.add_sink(node, PATH, "OpenOptions::open", args[:1])
                return True
            return False
        if name == "open" and args and base is None:
            # `opts.open(path)` on a name an `OpenOptions` chain was bound to:
            # settled once every binding has been read (`finish`).
            holder = syn.ident(inner)
            if holder is not None:
                unit.state.setdefault("opens", []).append((node, holder, args[:1]))
        if args and (name in _CLIENT_VERBS or name == "request") and self._is_client(unit, receiver):
            unit.add_sink(node, HTTP, f"Client::{name}", args[1:2] if name == "request" else args[:1])
            return True
        if name in _SQL_METHODS and args:
            unit.add_sink(node, SQL, f".{name}", args[:1], need=BUILT)
            return True
        if name in _NON_CARRY:
            return True
        if name in _CLEARS_PATH and not args:
            unit.join(node, [(unit.v(receiver), ALL & ~PATH)])
            return True
        if name == "parse":
            fn = node.child_by_field_name("function")
            targs = fn.child_by_field_name("type_arguments") if fn is not None and fn.type == "generic_function" else None
            if targs is not None and _NUMBERS.match(syn.text(targs, 32).strip("<>")):
                return True
            return False
        if name in _MUTATORS and args:
            holder = unit.base_name(receiver)
            if holder is not None:
                for arg in args:
                    unit.bind_name(holder, unit.v(arg))
                if name in _STRING_MUTATORS:
                    unit.built.add(unit.graph.name(holder))
            unit.pass_through(node, [receiver, *args])
            return True
        if name in _CARRY_ARGS:
            unit.path_through(node, [receiver, *args])
            return True
        if name in _SAME_TEXT and inner is not None:
            unit.set(node, unit.v(inner))
            if inner.id in unit._desc:
                unit._desc[node.id] = unit._desc[inner.id]
            return True
        return False

    def _is_client(self, unit: Unit, receiver: Any) -> bool:
        """A reqwest client: a name or field declared as a `Client`, or one made
        in place, in a file that names reqwest."""
        syn = unit.syntax
        if not _names_reqwest(unit.file):
            return False
        node = syn.unwrap(receiver)
        if node is None:
            return False
        name = syn.ident(node)
        if name is None:
            member = syn.member(node)
            name = member[1] if member is not None and node.type == "field_expression" else None
        if name is not None:
            return unit.file.kinds.get(name) == "client"
        for _ in range(8):
            call = syn.call(node) if node is not None else None
            if call is None:
                return False
            if call.name in ("new", "builder") and call.receiver is not None and syn.text(call.receiver, 64).endswith("Client"):
                return True
            node = syn.unwrap(call.receiver)
        return False

    # -- commands -------------------------------------------------------------------

    def _command_arg(self, unit: Unit, node: Any, call: Call, base: tuple[_Argv, tuple[str, str | None]] | None) -> None:
        """`.arg(x)` or `.args([...])` on a `Command`: a sink for what the shell
        named as its program runs as a script (`_argv_step`). On a builder chain
        each link carries on from the link before it; on a variable holding the
        command the calls are read in source order once all are known
        (`finish`), since the pass reads a function's last statement first."""
        syn = unit.syntax
        items = self._arg_items(unit, call)
        if base is None:
            name = syn.ident(syn.unwrap(call.receiver))
            if name is None:
                return
            base = (_NOT_SHELL, ("name", name))
        state, root = base
        if root[0] == "program":
            state, read = _argv_step(state, items)
            unit.add_sink(node, SHELL, f"Command::{call.name}", read)
        elif root[0] == "name" and root[1] is not None:
            _argv_log(unit, root[1]).append((node.end_byte, 1, (node, items, call.name)))
        _chains(unit)[node.id] = (state, root)

    def _arg_items(self, unit: Unit, call: Call) -> list[tuple[str | None, list[Any]]]:
        """(literal text, values) for each argument a `.arg` or `.args` call adds."""
        syn = unit.syntax
        if not call.args:
            return []
        first = call.args[0]
        if call.name == "arg":
            return [(_literal_text(syn, first), [first])]
        node = syn.unwrap(first)
        if node is None:
            return []
        items = syn.collection(node)
        if items is not None:
            return [(_literal_text(syn, item), [item]) for item in items]
        macro = syn.call(node)
        if macro is not None and macro.name == "vec!":
            return _vec_items(unit, node)
        return [(None, [first])]

    def assigned(self, unit: Unit, target: Any, value: Any) -> None:
        """`let mut c = Command::new("sh")`: `c` holds a new command from here
        on, a shell's with the arguments its chain already gave it
        (`.arg("-c")`), or a fixed program's, whose arguments are not read."""
        syn = unit.syntax
        if value.parent is not None and value.parent.type == "match_expression":
            # A match arm is read before what it matches (that is not inside the
            # arm), so its binding is made once every value is known (`finish`).
            unit.state.setdefault("arms", []).append((target, value))
            return
        inner = syn.unwrap(value)
        found = _chains(unit).get(inner.id) if inner is not None else None
        name = syn.ident(syn.unwrap(target))
        if found is None or name is None:
            return
        state, root = found
        if root[0] == "program":
            _argv_log(unit, name).append((value.end_byte, 0, state))
        elif root[0] == "open":
            unit.state.setdefault("openers", set()).add(name)
        if value.parent is not None and value.parent.type == "compound_assignment_expr":
            unit.built.add(unit.graph.name(name))

    def finish(self, unit: Unit) -> None:
        for target, value in unit.state.get("arms", []):
            unit.bind(target, unit.v(value))
        for events in unit.state.get("argv", {}).values():
            # Each name's commands and `.arg` calls in source order: a call
            # reads on from the one before it, and a new command starts over.
            state: _Argv | None = None
            for _end, kind, event in sorted(events, key=lambda each: (each[0], each[1])):
                if kind == 0:
                    state = event
                elif state is not None and state.kind is not None:
                    node, items, method = event
                    state, read = _argv_step(state, items)
                    unit.add_sink(node, SHELL, f"Command::{method}", read)
        for node, name, args in unit.state.get("opens", []):
            if name in unit.state.get("openers", set()):
                unit.add_sink(node, PATH, "OpenOptions::open", args)

    # -- macros -----------------------------------------------------------------------

    def _macro(self, unit: Unit, node: Any, name: str) -> None:
        tree = next((child for child in named(node) if child.type == "token_tree"), None)
        if tree is None:
            return
        fmt, names, has_format = _tokens(unit.syntax, tree)
        graph = unit.graph
        if name in ("format", "format_args", "concat"):
            head = fmt.split("{", 1)[0]
            fixed = bool(FIXED_HOST_RE.match(head + "\x00")) and "{" in fmt
            vertex = unit.join(node, ((graph.name(n), ALL & ~HTTP if fixed else ALL) for n in names), new=True)
            if vertex is not None:
                unit.built.add(vertex)
            unit._desc[node.id] = re.sub(r"\{[^{}]*\}", "\x00", fmt)[:DESC_CAP]
        elif name in ("write", "writeln") and names:
            # `write!(sql, "... {}", x)`: `sql` now holds a string built from `x`.
            for each in names[1:]:
                unit.bind_name(names[0], graph.name(each))
            unit.built.add(graph.name(names[0]))
        elif name == "vec":
            unit.join(node, ((graph.name(n), ALL) for n in names))
        elif name in _SQL_MACROS and has_format and names:
            unit.add_sink(node, SQL, f"{name}!", [graph.name(n) for n in names])


def _names_reqwest(file: File) -> bool:
    """Whether the file names reqwest, searched once per file: every client
    call asks."""
    found = getattr(file, "_names_reqwest", None)
    if found is None:
        found = b"reqwest" in file.src
        setattr(file, "_names_reqwest", found)
    return bool(found)


def _chains(unit: Unit) -> dict[int, tuple[_Argv, tuple[str, str | None]]]:
    """Per call node on a `Command` builder chain: where its program's
    arguments stand after it (`_Argv`), and the chain's root, read once per
    call (each link reads the link before it, never the whole chain)."""
    found = unit.state.get("chains")
    if found is None:
        found = unit.state["chains"] = {}
    return found  # type: ignore[no-any-return]


def _argv_log(unit: Unit, name: str) -> list[tuple[int, int, Any]]:
    """The commands bound to `name` (kind 0, with their `_Argv`) and the `.arg`
    and `.args` calls on it (kind 1), each keyed by where it ends."""
    found: dict[str, list[tuple[int, int, Any]]] = unit.state.setdefault("argv", {})
    return found.setdefault(name, [])


class _Argv(NamedTuple):
    """Where a command's arguments stand. `kind` is the program's: `posix`,
    `cmd`, `pwsh`, `env`, `flags` (a program env runs that is none of these,
    read as every shell was before this arm read options) or None (any other
    program, or one named through a variable: nothing is read). `flagged` is a
    POSIX shell's `-c` seen; `rest`, every later non-literal read."""

    kind: str | None
    flagged: bool = False
    rest: bool = False
    value_next: bool = False
    ended: bool = False
    done: bool = False


_NOT_SHELL = _Argv(None)


def _shell_kind(program: str | None, via_env: bool = False) -> str | None:
    """The `_Argv` kind of a program named as a literal, by the name its path
    ends in (`/usr/local/bin/bash`, `C:\\Windows\\System32\\cmd.exe`)."""
    if program is None:
        return "flags" if via_env else None
    base = re.split(r"[\\/]", program.strip())[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return _SHELL_NAMES.get(base, "flags" if via_env else None)


def _argv_step(state: _Argv, items: list[tuple[str | None, list[Any]]]) -> tuple[_Argv, list[Any]]:
    """The values one `.arg` or `.args` call gives the program as its script,
    and where its arguments stand after them."""
    read: list[Any] = []
    for literal, values in items:
        if state.kind is None or state.done:
            break
        state, reads = _argv_item(state, literal)
        if reads:
            read.extend(values)
    return state, read


def _argv_item(state: _Argv, literal: str | None) -> tuple[_Argv, bool]:
    """One argument, as its literal text or None: where the arguments stand
    after it, and whether the program runs it as (part of) its script."""
    if state.value_next:
        return state._replace(value_next=False), False
    if state.rest:
        return state, literal is None
    if state.kind == "posix":
        return _posix_item(state, literal)
    if state.kind == "env":
        return _env_item(state, literal), False
    if state.kind == "flags":
        return state._replace(rest=literal in _SHELL_FLAGS), False
    flags, stops = _SWITCH_SHELLS[state.kind or ""]
    lowered = literal[:_SHELL_FLAG_CAP].lower() if literal is not None else None
    if lowered in stops:
        # PowerShell's `-File`: what follows is the script's path and its own
        # parameters, so a later `-Command` is one of them.
        return state._replace(done=True), False
    return state._replace(rest=lowered in flags), False


def _posix_item(state: _Argv, literal: str | None) -> tuple[_Argv, bool]:
    """One argument to a POSIX shell. Its options run to the first operand,
    which after a `-c` (alone or in a cluster such as `-lc`) is the script and
    otherwise a script file, whose `$1` and on the rest are. A non-literal
    before the `-c` may be an option and is read as one (after a `--` it is the
    script file, and no `-c` can follow); after the `-c` it may be the
    script, so it and every non-literal after it are read. After a literal
    script the operands are read only where it may run them
    (`_runs_operands`)."""
    if literal is None:
        return (state._replace(rest=True), True) if state.flagged else (state, False)
    text = literal[:_SHELL_FLAG_CAP]
    if state.ended or not text.startswith(("-", "+")):
        if state.flagged and _runs_operands(literal):
            return state._replace(rest=True), False
        return state._replace(done=True), False
    if text in ("-", "--"):
        return state._replace(ended=True), False
    if text in _POSIX_VALUE_OPTIONS:
        return state._replace(value_next=True), False
    return state._replace(flagged=state.flagged or bool(_POSIX_SCRIPT_FLAG_RE.match(text))), False


def _runs_operands(script: str) -> bool:
    """Whether a literal POSIX script may run the operands after it. It may
    not when it reads none of them, or when it is only `_DATA_COMMANDS`
    commands joined by `;`, `&&` or a newline, with no pipe, redirection,
    substitution or assignment, each operand it reads a whole double-quoted
    argument (`"$1"`, `"$@"`, `"${1}"`) not straight after an option
    (`git log "$1"`). Anything else may: `eval "$1"`, `"$1" --version`,
    `python3 -c "$1"`, `echo "$1" | sh`, `cd "$1" && make`, a `getopts` or
    `for` loop, which read them with no `$1` written, and a script too long
    to have been read whole."""
    if len(script) >= _SCRIPT_CAP or _IMPLICIT_OPERANDS_RE.search(script):
        return True
    if not _POSITIONAL_RE.search(script):
        return False
    if _CARRIES_RE.search(script):
        return True
    for part in _SCRIPT_SPLIT_RE.split(script):
        words = part.split()
        if not words:
            continue
        if words[0] not in _DATA_COMMANDS:
            return True
        quoted = sum(
            1 for before, word in zip(words, words[1:])
            if _QUOTED_POSITIONAL_RE.match(word) and not before.startswith("-")
        )
        if quoted != len(_POSITIONAL_RE.findall(part)):
            return True
    return False


def _env_item(state: _Argv, literal: str | None) -> _Argv:
    """One argument to env: its options and NAME=value operands, then the
    program it runs, which reads the arguments after it. A program named
    through a variable is read as one that is none of the shells."""
    if literal is None:
        return _Argv("flags")
    if not state.ended and literal.startswith("-"):
        if literal == "--":
            return state._replace(ended=True)
        return state._replace(value_next=literal in _ENV_VALUE_OPTIONS)
    if "=" in literal:
        return state
    return _Argv(_shell_kind(literal, via_env=True))


def _path(unit: Unit, call: Call, scoped: bool) -> str | None:
    """The path a call names, its first segment resolved through the file's
    `use` items (`fs::read` after `use std::fs` is `std::fs::read`); None for a
    method called on a value."""
    imports = unit.file.imports
    if call.receiver is None:
        return imports.get(call.name, call.name)
    if not scoped:
        return None
    text = unit.syntax.text(call.receiver, 200).replace(" ", "")
    first, _sep, rest = text.partition("::")
    resolved = imports.get(first)
    if resolved:
        text = resolved + ("::" + rest if rest else "")
    return f"{text}::{call.name}"


def _attributes(syn: Syntax, fn: Any) -> list[str]:
    """The attributes written on a function, comments between them skipped."""
    out: list[str] = []
    node = fn.prev_named_sibling
    for _ in range(32):
        if node is None:
            break
        if node.type == "attribute_item":
            inner = named(node)
            if inner:
                out.append(syn.text(inner[0], 200).strip())
        elif "comment" not in node.type:
            break
        node = node.prev_named_sibling
    return out


def _in_server_handler(syn: Syntax, fn: Any) -> bool:
    body = fn.parent
    impl = body.parent if body is not None else None
    if impl is None or impl.type != "impl_item":
        return False
    trait = impl.child_by_field_name("trait")
    return trait is not None and _generic_base(syn.text(trait, 200)) == "ServerHandler"


def _tokens(syn: Syntax, tree: Any) -> tuple[str, list[str], bool]:
    """A macro's token tree, read once without recursion: the first string
    literal (a format string), the names it reads (inline `{name}` captures
    included; a name after `.` is a field or method and is skipped, a name
    before `!` is a macro), and whether a `format!` sits inside it."""
    fmt: str | None = None
    names: list[str] = []
    has_format = False
    stack = [tree]
    steps = 0
    while stack and steps < 20_000:
        current = stack.pop()
        children = current.children
        steps += len(children)
        later: list[Any] = []
        for index, child in enumerate(children):
            kind = child.type
            if kind == "token_tree":
                later.append(child)
            elif kind in ("string_literal", "raw_string_literal") and fmt is None:
                fmt = "".join(syn.text(c, 512) for c in child.children if c.type in ("string_content", "escape_sequence"))
            elif kind == "identifier":
                before = children[index - 1].type if index else ""
                after = children[index + 1].type if index + 1 < len(children) else ""
                text = syn.text(child, 128)
                if after == "!":
                    has_format = has_format or text == "format"
                elif before != ".":
                    names.append(text)
        stack.extend(reversed(later))
    fmt = fmt or ""
    names.extend(_INLINE_CAPTURE_RE.findall(fmt))
    return fmt, list(dict.fromkeys(names)), has_format


def _literal_text(syn: Syntax, node: Any) -> str | None:
    """A string literal's text as the program receives it, escapes decoded
    (`"git log \\"$1\\""`), up to `_SCRIPT_CAP` characters; a literal that long
    is left as read, so `_runs_operands` still sees that it was cut."""
    text = syn.literal(node, _SCRIPT_CAP)
    inner = syn.unwrap(node)
    if text is None or inner is None or inner.type != "string_literal" or len(text) >= _SCRIPT_CAP:
        return text
    return _RUST_ESCAPE_RE.sub(_unescape, text)


def _unescape(match: Any) -> str:
    """One Rust escape (`\\"`, `\\n`, `\\x41`, `\\u{41}`, a line continuation)."""
    body = match.group(0)[1:]
    try:
        if len(body) == 3 and body[0] == "x":
            return chr(int(body[1:], 16))
        if len(body) > 2 and body[0] == "u":
            return chr(int(body[2:-1], 16))
    except ValueError:
        return "\ufffd"
    if body[:1] == "\n":
        return ""
    return _RUST_ESCAPES.get(body, body)


def _vec_items(unit: Unit, macro: Any) -> list[tuple[str | None, list[Any]]]:
    """`vec!["-c", &cmd]`: each top-level element, as a literal or the names it reads."""
    syn = unit.syntax
    tree = next((child for child in named(macro) if child.type == "token_tree"), None)
    if tree is None:
        return []
    items: list[tuple[str | None, list[Any]]] = []
    literal: str | None = None
    values: list[Any] = []
    count = 0
    for child in tree.children[1:-1]:
        if child.type == ",":
            items.append((literal if not values and count == 1 else None, values))
            literal, values, count = None, [], 0
            continue
        count += 1
        if child.type == "string_literal":
            literal = _literal_text(syn, child)
        elif child.type == "identifier":
            values.append(unit.graph.name(syn.text(child, 128)))
    if count:
        items.append((literal if not values and count == 1 else None, values))
    return items


FAMILY = RustFamily()
SYNTAX = RustSyntax
