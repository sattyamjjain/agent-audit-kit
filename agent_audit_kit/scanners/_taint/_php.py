"""PHP adapter for the taint engine.

Sources are the parameters of a tool handler, recognised by how a framework
declares it:

  MCP PHP SDK       a method with `#[McpTool]` (`Mcp\\Capability\\Attribute`,
                    and php-mcp/server's `PhpMcp\\Server\\Attributes`), or the
                    `__invoke` of a class carrying it; a closure or arrow
                    function given to `->addTool(...)` (or php-mcp/server's
                    `->withTool(...)`)
  Laravel MCP       the `handle` method of a class extending
                    `Laravel\\Mcp\\Server\\Tool`: its `Request` parameter

Parameters the SDK injects are not sources: `RequestContext`, `ClientGateway`,
`SessionInterface`, `MessageFactory`, and, in Laravel, every parameter of
`handle` but the `Request`.

Sinks, each in its own rule: PHP-001 a command run by `exec`, `shell_exec`,
`system`, `passthru`, `popen`, `proc_open`, `pcntl_exec`, backticks, or Symfony
Process (`Process::fromShellCommandline`, `new Process`) whose command line or
program is the argument, or a shell given `-c` and the argument; PHP-002 the
argument evaluated (`eval`, `assert`, `create_function`), included (`include`,
`require` and their `_once` forms) or called as a function by name
(`call_user_func`, `$name(...)`); PHP-003 a path reaching a filesystem function
(`file_get_contents`, `file_put_contents`, `fopen`, `unlink` and the rest),
`SplFileObject`, a directory iterator or Laravel's `File` facade; PHP-004 the
URL of `curl_init`, `CURLOPT_URL`, `get_headers`, `fsockopen`, a Guzzle or
Symfony HttpClient request, Laravel's `Http` facade, or a Guzzle `base_uri`;
PHP-005 SQL built from the argument by interpolation, `.`, `sprintf` or
`implode`, run by `mysqli_query`, `pg_query` and their kin, PDO, mysqli,
Doctrine DBAL, WordPress's `$wpdb`, Laravel's `DB` facade or a query builder's
`*Raw` methods.
"""

from __future__ import annotations

import functools
import re
from typing import Any

from ._clike import BUILT, FIXED_HOST_RE, NORMALISING, Call, Entry, Family, File, Param, Syntax, Unit, named
from ._core import ALL, EVAL, HTTP, PATH, SHELL, SQL, EntryPoint

GRAMMAR = "tree-sitter-php"
SUFFIXES = (".php",)

MARKER_RE = re.compile(r"\bMcpTool\b|->\s*(?:addTool|withTool)\s*\(|\bLaravel\\Mcp\\")

INJECTED = frozenset({"RequestContext", "ClientGateway", "SessionInterface", "MessageFactory"})
#: Parameter types that cannot hold text, so cannot carry an injection.
SCALARS = frozenset({"int", "float", "bool", "true", "false"})

_SHELLS = frozenset({"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/env", "cmd", "cmd.exe", "powershell", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-lc", "-Command"})
_COMMANDS = frozenset({"exec", "shell_exec", "system", "passthru", "popen"})
_EVALS = frozenset({"eval", "assert"})
_CALLS_BY_NAME = frozenset({"call_user_func", "call_user_func_array", "forward_static_call", "forward_static_call_array"})
_FILE_ONE = frozenset({
    "file_get_contents", "file_put_contents", "fopen", "file", "readfile", "unlink", "rmdir", "mkdir",
    "touch", "scandir", "opendir", "glob", "chmod", "chown", "chgrp", "parse_ini_file", "highlight_file",
    "show_source", "tempnam", "dir", "lchown", "lchgrp", "fileperms", "readlink", "gzopen", "gzfile",
    "md5_file", "sha1_file", "hash_file",
})
_FILE_TWO = frozenset({"copy", "rename", "symlink", "link", "move_uploaded_file"})
_FILE_OBJECTS = frozenset({"SplFileObject", "DirectoryIterator", "RecursiveDirectoryIterator", "FilesystemIterator", "GlobIterator"})
_FILE_FACADE = frozenset({"get", "put", "append", "prepend", "delete", "copy", "move", "lines", "sharedGet", "replace", "chmod", "deleteDirectory", "files", "allFiles"})
_HTTP_ONE = frozenset({"curl_init", "get_headers", "fsockopen", "pfsockopen", "stream_socket_client"})
_HTTP_VERBS = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options", "getAsync", "postAsync", "putAsync",
    "patchAsync", "deleteAsync", "headAsync",
})
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
#: The SQL argument of each procedural query function; -1 for the last.
_SQL_FUNCTIONS = {
    "mysqli_query": 1, "mysqli_multi_query": 1, "mysqli_real_query": 1, "mysqli_prepare": 1,
    "pg_query": -1, "pg_send_query": -1, "pg_prepare": -1, "mysql_query": 0, "sqlsrv_query": 1,
    "sqlsrv_prepare": 1, "oci_parse": 1, "odbc_exec": 1, "odbc_prepare": 1, "db2_exec": 1,
}
_SQL_METHODS = frozenset({
    "query", "exec", "prepare", "multi_query", "real_query", "executeQuery", "executeStatement",
    "createQuery", "createNativeQuery", "querySingle", "get_results", "get_var", "get_row", "get_col",
    "whereRaw", "orWhereRaw", "selectRaw", "orderByRaw", "havingRaw", "orHavingRaw", "groupByRaw", "fromRaw",
})
_SQL_FACADE = frozenset({"select", "selectOne", "statement", "unprepared", "insert", "update", "delete", "raw", "affectingStatement", "cursor", "scalar"})
_CLEARS = frozenset({
    "intval", "floatval", "boolval", "is_numeric", "is_int", "is_string", "is_array", "ctype_digit",
    "ctype_alnum", "ctype_alpha", "count", "strlen", "mb_strlen", "in_array", "array_key_exists",
    "preg_match", "str_contains", "str_starts_with", "str_ends_with", "file_exists", "is_file", "is_dir",
    "is_readable", "is_writable", "hash", "md5", "sha1", "crc32", "uniqid", "random_int",
})
_SQL_ESCAPES = {"mysqli_real_escape_string": 1, "pg_escape_string": -1, "pg_escape_literal": -1, "pg_escape_identifier": -1, "sqlite_escape_string": 0}
_PASSES = frozenset({
    "trim", "ltrim", "rtrim", "strtolower", "strtoupper", "ucfirst", "lcfirst", "ucwords", "str_replace",
    "str_ireplace", "preg_replace", "substr", "mb_substr", "str_pad", "str_repeat", "urldecode",
    "rawurldecode", "base64_decode", "html_entity_decode", "htmlspecialchars_decode", "stripslashes",
    "strval", "json_encode", "json_decode", "array_values", "array_merge", "array_slice", "array_filter",
    "array_unique", "current", "reset", "end", "array_pop", "array_shift", "explode", "realpath", "dirname",
    "strip_tags", "htmlspecialchars", "htmlentities", "nl2br", "addslashes", "escapeshellcmd", "urlencode",
    "rawurlencode", "http_build_query", "strrev", "wordwrap", "mb_strtolower", "mb_strtoupper", "iconv",
    "mb_convert_encoding", "array_reverse", "array_keys", "compact",
})
_BUILT = frozenset({"implode", "join", "str_replace", "strtr", "vsprintf"})
_MUTATORS = frozenset({"array_push", "array_unshift"})

_FRAMEWORK_NAMES = {"mcp-php-sdk": "MCP PHP SDK", "laravel-mcp": "Laravel MCP"}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


def load_parser() -> Any | None:
    try:
        import tree_sitter_php as grammar
        from tree_sitter import Language, Parser

        return Parser(Language(grammar.language_php()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str = "php") -> Any | None:
    return load_parser()


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR} {version(GRAMMAR)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


def _simple(text: str) -> str:
    return text.strip().lstrip("?\\").rsplit("\\", 1)[-1]


class PhpSyntax(Syntax):
    lang = "PHP"
    identifiers = frozenset({"variable_name"})
    # `self::` and `static::` call the class's own methods; `$this` is listed
    # among the file's classes by `class_name`, so `$this->m()` does too.
    this_types = frozenset({"relative_scope"})
    functions = frozenset({"method_declaration", "function_definition"})
    lambdas = frozenset({"anonymous_function", "arrow_function"})
    call_types = frozenset({
        "function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
        "scoped_call_expression", "object_creation_expression", "shell_command_expression",
        "include_expression", "include_once_expression", "require_expression", "require_once_expression",
        "augmented_assignment_expression",
    })

    def __init__(self, file: File) -> None:
        super().__init__(file)
        #: (method, framework, shape, tool name, seed rule) for each tool class's handler.
        self.tool_methods: list[tuple[Any, str, str, str | None, str]] = []
        #: Names of the functions (not methods) the file defines: a bare call reaches these.
        self.functions_defined: set[str] = set()

    def name_text(self, node: Any | None) -> str:
        return "".join(self.text(node, 200).split()) if node is not None else ""

    def _args(self, node: Any) -> list[Any]:
        found = node.child_by_field_name("arguments")
        if found is None:
            found = next((c for c in named(node) if c.type == "arguments"), None)
        return [c for c in named(found) if c.type in ("argument", "variadic_unpacking")] if found is not None else []

    def call_view(self, node: Any) -> Call | None:
        kind = node.type
        if kind == "shell_command_expression":
            return Call(None, "`", [])
        if kind.startswith(("include", "require")):
            inner = named(node)
            return Call(None, "include", inner[-1:])
        if kind == "augmented_assignment_expression":
            op = node.child_by_field_name("operator")
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op is None or op.type != ".=" or left is None or right is None:
                return None
            return Call(left, ".=", [right])
        args = self._args(node)
        lambdas = [inner for inner in (self.unwrap(a) for a in args) if inner is not None and inner.type in self.lambdas]
        if kind == "object_creation_expression":
            kind_node = next((c for c in named(node) if c.type in ("name", "qualified_name")), None)
            return Call(None, _simple(self.name_text(kind_node)), args, True, lambdas=lambdas)
        if kind == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn is None:
                return None
            if fn.type in ("name", "qualified_name"):
                return Call(None, _simple(self.name_text(fn)), args, lambdas=lambdas)
            # `$name(...)`: a function called by the name a value holds.
            return Call(fn, "()", args, lambdas=lambdas)
        name = node.child_by_field_name("name")
        if name is None or name.type != "name":
            return None
        if kind == "scoped_call_expression":
            return Call(node.child_by_field_name("scope"), self.text(name, 128), args, lambdas=lambdas)
        return Call(node.child_by_field_name("object"), self.text(name, 128), args, lambdas=lambdas)

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_expression", "error_suppression_expression", "by_ref", "reference_modifier"):
            inner = named(node)
            return inner[-1] if inner else None
        if kind in ("argument", "variadic_unpacking"):
            inner = [c for c in named(node) if node.child_by_field_name("name") is None or c.id != node.child_by_field_name("name").id]
            return inner[-1] if inner else None
        if kind == "cast_expression":
            # `(int)`, `(float)` and `(bool)` keep nothing of the value.
            cast = node.child_by_field_name("type")
            if cast is not None and self.text(cast, 16).strip().lower() in ("string", "array", "object", "binary"):
                return node.child_by_field_name("value")
            return None
        if kind == "array_element_initializer":
            inner = named(node)
            return inner[-1] if inner else None
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type in ("member_access_expression", "nullsafe_member_access_expression"):
            obj, name = node.child_by_field_name("object"), node.child_by_field_name("name")
            if obj is None or name is None:
                return None
            return obj, self.text(name, 128)
        return None

    def index(self, node: Any) -> Any | None:
        if node.type != "subscript_expression":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        kind = node.type
        if kind in ("string", "nowdoc"):
            return ["".join(self.text(c, 512) for c in node.children if c.type in ("string_content", "string_value", "escape_sequence", "nowdoc_string"))]
        if kind == "heredoc":
            body = node.child_by_field_name("value")
            return self._parts(body) if body is not None else [""]
        if kind in ("encapsed_string", "shell_command_expression"):
            return self._parts(node)
        return None

    def _parts(self, node: Any) -> list[str | tuple[str, Any]]:
        out: list[str | tuple[str, Any]] = []
        for child in node.children:
            if child.type in ("string_content", "string_value", "escape_sequence"):
                out.append(self.text(child, 512))
            elif child.is_named and "comment" not in child.type:
                out.append(("node", child))
        return out

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        if op.type == ".":
            return left, "+", right
        if op.type == "??":
            return left, "??", right
        return None

    def choice(self, node: Any) -> list[Any] | None:
        if node.type == "conditional_expression":
            body = node.child_by_field_name("body") or node.child_by_field_name("condition")
            return [b for b in (body, node.child_by_field_name("alternative")) if b is not None]
        if node.type == "match_expression":
            block = node.child_by_field_name("body")
            arms = named(block) if block is not None else []
            return [v for v in (arm.child_by_field_name("return_expression") for arm in arms) if v is not None]
        return None

    def collection(self, node: Any) -> list[Any] | None:
        if node.type == "array_creation_expression":
            return [c for c in named(node) if c.type == "array_element_initializer"]
        return None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind in ("assignment_expression", "reference_assignment_expression", "augmented_assignment_expression"):
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "foreach_statement":
            parts = [c for c in named(node) if c.type != "compound_statement" and c.id != (node.child_by_field_name("body") or node).id]
            if len(parts) < 2:
                return None
            target = parts[1]
            if target.type == "pair":
                values = named(target)
                target = values[-1] if values else target
            return [(target, parts[0], True)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_statement":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        if fn.type != "arrow_function":
            return None
        return fn.child_by_field_name("body")

    def params(self, fn: Any) -> list[Param]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        out = []
        for child in named(params):
            if child.type not in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                continue
            name = child.child_by_field_name("name")
            kind = child.child_by_field_name("type")
            out.append(Param(self.text(name, 128) if name is not None else "", self.name_text(kind), ()))
        return out

    def attributes_of(self, node: Any) -> list[tuple[str, Any]]:
        """(name, attribute) for each attribute written on a declaration."""
        found = node.child_by_field_name("attributes")
        lists = [found] if found is not None else [c for c in named(node) if c.type == "attribute_list"]
        out = []
        for attribute_list in lists:
            for group in named(attribute_list):
                for attribute in named(group):
                    if attribute.type == "attribute":
                        name = next((c for c in named(attribute) if c.type in ("name", "qualified_name")), None)
                        if name is not None:
                            out.append((_simple(self.name_text(name)), attribute))
        return out

    def attribute_value(self, attribute: Any, key: str) -> str | None:
        """`name: 'x'`, or the first positional literal."""
        args = attribute.child_by_field_name("parameters")
        for arg in named(args) if args is not None else []:
            label = arg.child_by_field_name("name")
            values = [c for c in named(arg) if label is None or c.id != label.id]
            if label is not None and self.text(label, 32) == key and values:
                return self.literal(values[-1], 80)
            if label is None and values:
                return self.literal(values[-1], 80)
        return None

    def condition(self, node: Any) -> Any | None:
        if node.type in ("if_statement", "else_if_clause", "while_statement"):
            return node.child_by_field_name("condition")
        return None

    def target_names(self, target: Any) -> list[str]:
        name = self.ident(target)
        if name is not None:
            return [name]
        if target.type in ("list_literal", "array_creation_expression", "array_element_initializer", "pair"):
            out: list[str] = []
            for child in named(target):
                out.extend(self.target_names(child))
            return out
        return []

    def method_name(self, node: Any) -> str | None:
        if node.type not in self.functions:
            return None
        name = node.child_by_field_name("name")
        if name is None:
            return None
        text = self.text(name, 128)
        if node.type == "function_definition":
            self.functions_defined.add(text)
        return text

    def class_name(self, node: Any) -> str | None:
        """A class's name; `$this`, so a call on it is a call to the file's own
        methods. Records the handler of each tool class as the file is walked."""
        kind = node.type
        if kind == "variable_name":
            return "$this" if self.text(node, 6) == "$this" else None
        if kind != "class_declaration":
            return None
        name = node.child_by_field_name("name")
        class_name = self.text(name, 128) if name is not None else None
        body = node.child_by_field_name("body")
        if body is None:
            return class_name
        methods = {self.method_name(m): m for m in named(body) if m.type == "method_declaration"}
        attribute = next((a for n, a in self.attributes_of(node) if n == "McpTool"), None)
        if attribute is not None and methods.get("__invoke") is not None:
            tool = self.attribute_value(attribute, "name") or class_name
            self.tool_methods.append((methods["__invoke"], "mcp-php-sdk", "#[McpTool] class", tool, "all"))
        base = next((c for c in named(node) if c.type == "base_clause"), None)
        parent = next((c for c in named(base) if c.type in ("name", "qualified_name")), None) if base is not None else None
        if parent is not None and methods.get("handle") is not None:
            self.tool_methods.append((methods["handle"], "laravel-mcp", "Tool::handle", class_name, self.name_text(parent)))
        return class_name

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "namespace_use_declaration":
            return None
        prefix = next((c for c in named(node) if c.type == "namespace_name"), None)
        head = self.name_text(prefix) + "\\" if prefix is not None else ""
        group = node.child_by_field_name("body")
        clauses = named(group) if group is not None else [c for c in named(node) if c.type == "namespace_use_clause"]
        out = []
        for clause in clauses:
            if clause.type != "namespace_use_clause":
                continue
            target = next((c for c in named(clause) if c.type in ("qualified_name", "name")), None)
            alias = clause.child_by_field_name("alias")
            if target is None:
                continue
            full = (head + self.name_text(target)).lstrip("\\")
            out.append((self.text(alias, 128) if alias is not None else full.rsplit("\\", 1)[-1], full))
        return out

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        kind = node.type
        if kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "variable_name" and right is not None:
                return [(self.text(left, 128), "", right)]
            return None
        if kind == "property_declaration":
            type_node = node.child_by_field_name("type")
            out = []
            for element in named(node):
                if element.type == "property_element":
                    name = element.child_by_field_name("name") or next((c for c in named(element) if c.type == "variable_name"), None)
                    if name is not None:
                        out.append((self.text(name, 128).lstrip("$"), self.name_text(type_node), None))
            return out
        if kind == "property_promotion_parameter":
            name = node.child_by_field_name("name")
            if name is not None:
                return [(self.text(name, 128).lstrip("$"), self.name_text(node.child_by_field_name("type")), None)]
        return None


class PhpFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-PHP-001",
        EVAL: "AAK-TAINT-PHP-002",
        PATH: "AAK-TAINT-PHP-003",
        HTTP: "AAK-TAINT-PHP-004",
        SQL: "AAK-TAINT-PHP-005",
    }
    # `realpath(...)` gives a normalised path; `str_starts_with` on one is a
    # containment check, written as a function of the path (`checked`).
    normalising = NORMALISING | frozenset({"realpath"})
    starts_with = frozenset({"str_starts_with"})

    def checked(self, unit: Unit, call: Call) -> list[str] | None:
        """`str_starts_with($path, $root)`: read as the method-shaped check on
        its first argument, which the engine knows."""
        if call.name in self.starts_with and call.receiver is None and call.args:
            return unit._checked(Call(call.args[0], call.name, call.args[1:]))
        return None

    def kind(self, type_text: str, value_text: str) -> str | None:
        simple = _simple(type_text) if type_text else ""
        if simple in ("HttpClientInterface", "ClientInterface") or "GuzzleHttp\\Client" in value_text or "HttpClient::create" in value_text:
            return "http"
        if simple == "Client" or re.match(r"\s*new\s+Client\s*\(", value_text):
            return "http-guzzle"
        return None

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        assert isinstance(syn, PhpSyntax)
        for fns in file.methods.values():
            for fn in fns:
                attribute = next((a for n, a in syn.attributes_of(fn) if n == "McpTool"), None)
                if attribute is None:
                    continue
                tool = syn.attribute_value(attribute, "name") or syn.method_name(fn)
                file.add(Entry(fn, _seeds(syn.params(fn), "all"), EntryPoint("mcp-php-sdk", "#[McpTool]", tool, int(fn.start_point[0]) + 1)))
        for fn, framework, shape, tool, rule in syn.tool_methods:
            if framework == "laravel-mcp":
                # `rule` holds the parent class as written: a full name, or one the file imports.
                written = rule.lstrip("\\")
                if (written if "\\" in written else file.imports.get(written, "")) != "Laravel\\Mcp\\Server\\Tool":
                    continue
                rule = "request"
            file.add(Entry(fn, _seeds(syn.params(fn), rule), EntryPoint(framework, shape, tool, int(fn.start_point[0]) + 1)))
        for node in file.calls:
            call = syn.call(node)
            if call is None or call.name not in ("addTool", "withTool") or call.receiver is None or not call.lambdas:
                continue
            handler = _named_arg(syn, call.args, "handler") or (call.args[0] if call.args else None)
            fn = syn.unwrap(handler)
            if fn is None or fn.type not in syn.lambdas:
                continue
            name = _named_arg(syn, call.args, "name") or (call.args[1] if len(call.args) > 1 and call.args[1].child_by_field_name("name") is None else None)
            tool = syn.literal(name, 80) if name is not None else None
            file.add(Entry(fn, _seeds(syn.params(fn), "all"), EntryPoint("mcp-php-sdk", f"->{call.name}()", tool, int(node.start_point[0]) + 1)))

    # -- sinks, sanitizers and pass-throughs --------------------------------------

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        syn = unit.syntax
        assert isinstance(syn, PhpSyntax)
        name, args = call.name, call.args
        bare = call.receiver is None and not call.new
        scoped = node.type == "scoped_call_expression"
        cls = _simple(syn.name_text(call.receiver)) if scoped else None
        method = not bare and not scoped and not call.new
        receiver = syn.unwrap(call.receiver)
        on_self = receiver is not None and (receiver.type in syn.this_types or syn.ident(receiver) == "$this")
        if (bare and name in syn.functions_defined) or (on_self and name in unit.file.methods):
            return False  # the file's own function or method: followed one hop
        if name == "`":
            unit._template(node, syn.string(node) or [])
            unit.add_sink(node, SHELL, "backticks", [node])
            return True
        if name == ".=":
            vertex = unit.pass_through(node, [call.receiver, *args])
            base = unit.base_name(call.receiver)
            if vertex is not None:
                unit.built.add(vertex)
                if base is not None:
                    unit.bind_name(base, vertex)
            return True
        # Sanitizers and values that carry nothing.
        if bare and name in _CLEARS:
            return True
        if bare and name == "filter_var":
            flag = syn.text(args[1], 64) if len(args) > 1 else ""
            if any(word in flag for word in ("INT", "FLOAT", "BOOL")):
                return True
            unit.pass_through(node, args[:1])
            return True
        if bare and name == "basename":
            unit.pass_through(node, args[:1], ALL & ~PATH)
            return True
        if bare and name == "escapeshellarg":
            unit.pass_through(node, args[:1], ALL & ~SHELL)
            return True
        if bare and name in _SQL_ESCAPES:
            unit.pass_through(node, _pick(args, _SQL_ESCAPES[name]), ALL & ~SQL)
            return True
        if method and name == "quote":
            unit.pass_through(node, args[:1], ALL & ~SQL)
            return True
        # PHP-001: commands.
        if bare and name in _COMMANDS and args:
            unit.add_sink(node, SHELL, name, args[:1])
            return True
        if bare and name in ("proc_open", "pcntl_exec") and args:
            self._command(unit, node, args[0], f"{name}")
            return True
        if (scoped and cls == "Process" and name == "fromShellCommandline") and args:
            unit.add_sink(node, SHELL, "Process::fromShellCommandline", args[:1])
            return True
        if call.new and name == "Process" and args:
            self._command(unit, node, args[0], "new Process")
            return True
        # PHP-002: code evaluated, included or called by name.
        if bare and name in _EVALS and args:
            unit.add_sink(node, EVAL, name, args[:1])
            return True
        if bare and name == "create_function" and args:
            unit.add_sink(node, EVAL, name, args[:2])
            return True
        if bare and name == "include" and args:
            unit.add_sink(node, EVAL, "include", args[:1])
            return True
        if bare and name in _CALLS_BY_NAME and args:
            unit.add_sink(node, EVAL, name, args[:1])
            return True
        if name == "()" and call.receiver is not None and node.type == "function_call_expression":
            unit.add_sink(node, EVAL, "a function called by name", [call.receiver])
            return True
        # PHP-003: files.
        if bare and (name in _FILE_ONE or name in _FILE_TWO) and args:
            unit.add_sink(node, PATH, name, args[:2] if name in _FILE_TWO else args[:1])
            return True
        if call.new and name in _FILE_OBJECTS and args:
            unit.add_sink(node, PATH, f"new {name}", args[:1])
            return True
        if scoped and cls == "File" and name in _FILE_FACADE and args and unit.file.imports.get("File", "Illuminate\\Support\\Facades\\File").startswith("Illuminate\\"):
            unit.add_sink(node, PATH, f"File::{name}", args[:2] if name in ("copy", "move") else args[:1])
            return True
        # PHP-004: outbound requests.
        if bare and name in _HTTP_ONE and args:
            unit.add_sink(node, HTTP, name, args[:1])
            return True
        if bare and name == "curl_setopt" and len(args) >= 3 and syn.text(args[1], 64).strip().endswith("CURLOPT_URL"):
            unit.add_sink(node, HTTP, "curl_setopt(CURLOPT_URL)", args[2:3])
            return True
        if method and name in ("request", "requestAsync") and len(args) >= 2 and (syn.literal(args[0]) or "").upper() in _HTTP_METHODS:
            unit.add_sink(node, HTTP, f"->{name}()", args[1:2])
            unit.from_receiver(node, call)
            return True
        if method and name in _HTTP_VERBS and args and self._http_client(unit, call.receiver):
            unit.add_sink(node, HTTP, f"->{name}()", args[:1])
            return True
        if args and name in _HTTP_VERBS and self._http_facade(syn, node, call):
            unit.add_sink(node, HTTP, f"Http::{name}", args[:1])
            return True
        if call.new and name == "Client" and args and _guzzle(unit, node):
            base = _array_value(syn, args[0], "base_uri")
            if base is not None:
                unit.add_sink(node, HTTP, "new Client(base_uri)", [base])
            return True
        # PHP-005: SQL built from the argument.
        if bare and name in _SQL_FUNCTIONS and args:
            unit.add_sink(node, SQL, name, _pick(args, _SQL_FUNCTIONS[name]), need=BUILT)
            return True
        if method and name in _SQL_METHODS and args:
            unit.add_sink(node, SQL, f"->{name}()", args[:1], need=BUILT)
            unit.from_receiver(node, call)
            return True
        if scoped and cls == "DB" and name in _SQL_FACADE and args:
            unit.add_sink(node, SQL, f"DB::{name}", args[:1], need=BUILT)
            return True
        return self._passes(unit, node, call, bare)

    def _passes(self, unit: Unit, node: Any, call: Call, bare: bool) -> bool:
        name, args = call.name, call.args
        if bare and name == "sprintf":
            _format(unit, node, args)
            return True
        if bare and name in _BUILT:
            vertex = unit.pass_through(node, args)
            if vertex is not None:
                unit.built.add(vertex)
            return True
        if bare and name in _PASSES:
            unit.pass_through(node, args)
            return True
        if bare and name in ("array_map", "array_walk", "array_filter", "usort") and len(args) >= 2:
            callback, items = (args[0], args[1]) if name == "array_map" else (args[1], args[0])
            fn = unit.syntax.unwrap(callback)
            if fn is not None and fn.type in unit.syntax.lambdas:
                params = unit.params_of(fn)
                if params:
                    unit.bind_name(params[0].name, unit.v(items))
            unit.pass_through(node, [items])
            return True
        if bare and name in _MUTATORS and args:
            target = unit.base_name(args[0])
            if target is not None:
                for arg in args[1:]:
                    unit.bind_name(target, unit.v(arg))
            return True
        return False

    def _http_client(self, unit: Unit, receiver: Any | None) -> bool:
        """A Guzzle or Symfony HTTP client: a variable or `$this` property
        declared or made as one."""
        syn = unit.syntax
        node = syn.unwrap(receiver)
        if node is None:
            return False
        name = syn.ident(node)
        member = syn.member(node)
        if name is None and member is not None and syn.ident(syn.unwrap(member[0])) == "$this":
            name = member[1]
        if name is None:
            inner = syn.call(node)
            return inner is not None and inner.new and inner.name == "Client" and _guzzle(unit, node)
        kind = unit.file.kinds.get(name)
        return kind == "http" or (kind == "http-guzzle" and unit.file.imports.get("Client", "").startswith("GuzzleHttp"))

    def _http_facade(self, syn: PhpSyntax, node: Any, call: Call) -> bool:
        """Laravel's `Http::get(...)`, or a verb at the end of a chain that
        starts there (`Http::withHeaders([...])->get(...)`)."""
        current: Any | None = node
        for _ in range(8):
            if current is None:
                return False
            if current.type == "scoped_call_expression":
                return _simple(syn.name_text(current.child_by_field_name("scope"))) == "Http"
            inner = syn.call(current)
            if inner is None or inner.receiver is None:
                return False
            current = syn.unwrap(inner.receiver)
        return False

    def _command(self, unit: Unit, node: Any, arg: Any, label: str) -> None:
        """The command line when it is a string, else (an array written in
        place) its program when that is not a literal, and the words after a
        shell's `-c` when it is a shell."""
        syn = unit.syntax
        inner = syn.unwrap(arg)
        items = syn.collection(inner) if inner is not None else None
        if items is None:
            unit.add_sink(node, SHELL, label, [arg])
            return
        if not items:
            return
        program = syn.literal(items[0])
        dangerous: list[Any] = []
        if program is None:
            dangerous.append(items[0])
        elif program.strip() in _SHELLS:
            for index, item in enumerate(items[1:], 1):
                if syn.literal(item) in _SHELL_FLAGS:
                    dangerous.extend(items[index + 1:])
                    break
        unit.add_sink(node, SHELL, label, dangerous)


def _seeds(params: list[Param], rule: str) -> list[tuple[tuple[str, ...], ...] | None]:
    """`all`: every parameter but an injected one or one typed as a number or a
    boolean, which cannot hold text; `request`: the `Request` one only."""
    if rule == "request":
        return [() if _simple(p.type) == "Request" else None for p in params]
    return [None if _simple(p.type) in INJECTED or _simple(p.type).lower() in SCALARS else () for p in params]


def _guzzle(unit: Unit, creation: Any) -> bool:
    """`new Client(...)` naming Guzzle's client, written out or imported."""
    written = next((c for c in named(creation) if c.type in ("name", "qualified_name")), None)
    text = unit.syntax.text(written, 200).lstrip("\\") if written is not None else ""
    return text.startswith("GuzzleHttp\\") or unit.file.imports.get(text, "").startswith("GuzzleHttp\\")


def _pick(args: list[Any], index: int) -> list[Any]:
    if not args:
        return []
    if index < 0:
        return args[-1:]
    return args[index:index + 1]


def _named_arg(syn: Syntax, args: list[Any], key: str) -> Any | None:
    for arg in args:
        label = arg.child_by_field_name("name")
        if label is not None and syn.text(label, 32) == key:
            return arg
    return None


def _array_value(syn: Syntax, arg: Any, key: str) -> Any | None:
    """The value under `'key' =>` in an array written in place."""
    node = syn.unwrap(arg)
    items = syn.collection(node) if node is not None else None
    for item in items or []:
        parts = named(item)
        if len(parts) == 2 and syn.literal(parts[0], 32) == key:
            return parts[1]
    return None


def _format(unit: Unit, node: Any, args: list[Any]) -> None:
    """`sprintf(fmt, ...)`: built from every argument; one placed after a fixed
    `scheme://host/` in the format only chooses the path."""
    if not args:
        return
    fmt = unit.string_desc(args[0])
    head = fmt.split("%", 1)[0]
    fixed = bool(FIXED_HOST_RE.match(head + "\x00")) and "%" in fmt
    parts = [(unit.v(args[0]), ALL)] + [(unit.v(arg), ALL & ~HTTP if fixed else ALL) for arg in args[1:]]
    vertex = unit.join(node, parts, new=True)
    if vertex is not None:
        unit.built.add(vertex)


FAMILY = PhpFamily()
SYNTAX = PhpSyntax
