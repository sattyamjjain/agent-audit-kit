"""Ruby adapter for the taint engine.

Sources are the parameters of a tool handler, recognised by how a framework
declares it:

  MCP Ruby SDK     a class whose superclass is `MCP::Tool`: its `def self.call`
                   (or `def call` in `class << self`); the block given to
                   `MCP::Tool.define(...)` or to a server's `define_tool(...)`
  fast-mcp         a class whose superclass is `FastMcp::Tool`, `ActionTool::Base`
                   or `ApplicationTool`: its `def call`

Every parameter is a source except `server_context:` (the SDK passes its own
context there) and a `&block` parameter. A tool class that inherits from a
class of the project's own is not read.

Sinks, each in its own rule: RUBY-001 a command run by `system`, `exec`,
`spawn`, backticks or `%x()`, `Open3`, `IO.popen` or `PTY.spawn` whose command
line or program is the argument, or a shell given `-c` and the argument;
RUBY-002 the argument evaluated (`eval`, `instance_eval`, `class_eval`,
`module_eval`), loaded (`load`, `require`, `require_relative`) or used as the
name of the method `send` or `public_send` calls; RUBY-003 a path reaching
`File`, `IO`, `FileUtils` or `Dir`, `Kernel#open`, or a `Pathname` method that
reads, writes or deletes, through `File.join`, `File.expand_path` and
`Pathname#join` too; RUBY-004 the URL of `Net::HTTP`, `URI.open`, HTTParty,
Faraday, RestClient, http.rb, Excon or Typhoeus; RUBY-005 SQL built from the
argument by interpolation, `+`, `%` or `format`, run by `execute`, `exec`,
`exec_query`, `query`, `find_by_sql` or an Active Record string condition
(`where`, `order`, `group`, `having`, `joins`, `pluck` and the rest).
"""

from __future__ import annotations

import functools
import re
from typing import Any

from ._clike import BUILT, FILE, FIXED_HOST_RE, NORMALISING, Call, Entry, Family, File, Param, Syntax, Unit, named
from ._core import ALL, EVAL, HTTP, PATH, SHELL, SQL, EntryPoint

GRAMMAR = "tree-sitter-ruby"
SUFFIXES = (".rb",)

MARKER_RE = re.compile(r"\b(?:MCP::Tool|FastMcp::Tool|ActionTool::Base|ApplicationTool|define_tool)\b")

#: The superclasses that make a class a tool, and the framework each names.
TOOL_BASES = {
    "MCP::Tool": "mcp-ruby-sdk",
    "FastMcp::Tool": "fast-mcp",
    "ActionTool::Base": "fast-mcp",
    "ApplicationTool": "fast-mcp",
}
INJECTED = frozenset({"server_context"})

_SHELLS = frozenset({"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/env", "cmd", "cmd.exe", "powershell", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-lc", "-ic", "-Command"})
_COMMANDS = frozenset({"system", "exec", "spawn"})
_OPEN3 = frozenset({
    "capture2", "capture2e", "capture3", "popen2", "popen2e", "popen3", "pipeline", "pipeline_r",
    "pipeline_w", "pipeline_rw", "pipeline_start",
})
_EVALS = frozenset({"eval", "instance_eval", "class_eval", "module_eval"})
_LOADS = frozenset({"load", "require", "require_relative"})
_SENDS = frozenset({"send", "public_send", "__send__"})

_FILE_ONE = frozenset({
    "read", "readlines", "write", "binread", "binwrite", "open", "new", "foreach", "delete", "unlink",
    "truncate", "readlink", "mkfifo", "sysopen",
})
_FILE_TWO = frozenset({"rename", "symlink", "link", "copy_stream"})
_FILEUTILS = frozenset({
    "rm", "rm_f", "rm_r", "rm_rf", "rmtree", "remove", "remove_dir", "remove_entry", "remove_entry_secure",
    "remove_file", "mv", "move", "cp", "copy", "cp_r", "copy_file", "copy_entry", "ln", "ln_s", "ln_sf",
    "link", "symlink", "mkdir", "mkdir_p", "makedirs", "mkpath", "rmdir", "touch", "chmod", "chmod_R",
    "chown", "chown_R", "install",
})
_DIR_ONE = frozenset({"glob", "entries", "children", "each_child", "foreach", "mkdir", "rmdir", "delete", "unlink", "open", "new"})
_PATHNAME_METHODS = frozenset({
    "read", "binread", "readlines", "write", "binwrite", "open", "delete", "unlink", "rmtree", "rmdir",
    "mkdir", "mkpath", "rename", "make_link", "make_symlink", "children", "entries", "each_child",
    "each_line", "opendir", "truncate", "sysopen",
})
_NET_HTTP = frozenset({"get", "get_response", "get_print", "post", "post_form", "start", "new"})
_HTTP_CLIENTS = frozenset({"HTTParty", "Faraday", "RestClient", "HTTP", "Excon", "Typhoeus"})
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "new"})
_SQL_METHODS = frozenset({
    "execute", "exec", "exec_query", "exec_params", "exec_update", "exec_delete", "exec_insert", "query",
    "select_all", "select_one", "select_value", "select_values", "select_rows", "find_by_sql",
    "count_by_sql", "where", "order", "reorder", "group", "having", "joins", "pluck", "from",
    "update_all", "delete_all", "prepare", "execute_batch",
})
_SQL_QUOTES = frozenset({
    "quote", "quote_string", "escape_string", "escape", "escape_literal", "sanitize_sql",
    "sanitize_sql_array", "sanitize_sql_like",
})
_NON_CARRY = frozenset({
    "to_i", "to_f", "to_r", "to_c", "zero?", "nonzero?", "positive?", "negative?", "empty?", "nil?",
    "blank?", "present?", "include?", "start_with?", "end_with?", "match?", "length", "size", "count",
    "bytesize", "hash", "eql?", "equal?", "between?", "any?", "all?", "none?", "one?", "exist?",
    "exists?", "file?", "directory?", "is_a?", "kind_of?", "instance_of?", "respond_to?", "frozen?",
    "key?", "has_key?", "member?", "value?", "odd?", "even?", "integer?", "finite?",
})
_CLEARS_BARE = frozenset({"Integer", "Float", "Rational", "Complex"})
_PASSES_BARE = frozenset({"String", "Array", "URI"})
_PASSES_STATIC = frozenset({
    ("File", "join"), ("File", "expand_path"), ("File", "absolute_path"), ("File", "realpath"),
    ("File", "realdirpath"), ("File", "dirname"), ("URI", "parse"), ("URI", "decode_www_form_component"),
    ("CGI", "unescape"), ("Base64", "decode64"), ("Base64", "strict_decode64"), ("Base64", "urlsafe_decode64"),
    ("JSON", "parse"), ("JSON", "generate"), ("JSON", "dump"), ("JSON", "pretty_generate"),
    ("Shellwords", "split"), ("Shellwords", "shellsplit"),
})
# Methods whose result carries their arguments as well as their receiver
# (`Pathname#join`, `gsub`); any other method on a value carries the value alone.
_ARG_CARRY = frozenset({"join", "gsub", "sub", "concat", "merge", "tr", "+", "/"})
_MUTATORS = frozenset({"push", "append", "unshift", "prepend", "insert", "store", "update", "merge!"})

_FRAMEWORK_NAMES = {"mcp-ruby-sdk": "MCP Ruby SDK", "fast-mcp": "fast-mcp"}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


def load_parser() -> Any | None:
    try:
        import tree_sitter_ruby as grammar
        from tree_sitter import Language, Parser

        return Parser(Language(grammar.language()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str = "ruby") -> Any | None:
    return load_parser()


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR} {version(GRAMMAR)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


class RubySyntax(Syntax):
    lang = "Ruby"
    identifiers = frozenset({"identifier", "constant"})
    this_types = frozenset({"self"})
    functions = frozenset({"method", "singleton_method"})
    lambdas = frozenset({"block", "do_block", "lambda"})
    # `a << b` is read as a call, so a family can treat it as an append.
    call_types = frozenset({"call", "subshell", "binary"})

    def __init__(self, file: File) -> None:
        super().__init__(file)
        #: (method, framework, shape, tool name) for each tool class's handler.
        self.tool_methods: list[tuple[Any, str, str, str | None]] = []
        self._heredoc_starts: list[Any] = []
        self._heredoc_bodies: list[Any] = []
        self._heredocs: dict[int, Any] | None = None

    def const_path(self, node: Any | None) -> str | None:
        """`Net::HTTP` for a constant or a `::` path written as names only."""
        node = self.unwrap(node)
        if node is None or node.type not in ("constant", "scope_resolution"):
            return None
        return "".join(self.text(node, 160).split()).lstrip(":") or None

    def call_view(self, node: Any) -> Call | None:
        kind = node.type
        if kind == "subshell":
            return Call(None, "`", [])
        if kind == "binary":
            op = node.child_by_field_name("operator")
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op is None or op.type != "<<" or left is None or right is None:
                return None
            return Call(left, "<<", [right])
        method = node.child_by_field_name("method")
        if method is None:
            return None
        arguments = node.child_by_field_name("arguments")
        args = [a for a in named(arguments) if a.type != "block_argument"] if arguments is not None else []
        block = node.child_by_field_name("block")
        lambdas = [block] if block is not None else []
        lambdas.extend(a for a in args if a.type == "lambda")
        return Call(node.child_by_field_name("receiver"), self.text(method, 128), args, lambdas=lambdas)

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_statements", "interpolation"):
            inner = named(node)
            return inner[-1] if inner else None
        if kind == "pair":
            return node.child_by_field_name("value")
        if kind in ("splat_argument", "hash_splat_argument"):
            inner = named(node)
            return inner[0] if inner else None
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type == "scope_resolution":
            scope, name = node.child_by_field_name("scope"), node.child_by_field_name("name")
            if scope is None or name is None:
                return None
            return scope, self.text(name, 128)
        if node.type == "call" and node.child_by_field_name("arguments") is None and node.child_by_field_name("block") is None:
            receiver, method = node.child_by_field_name("receiver"), node.child_by_field_name("method")
            if receiver is None or method is None:
                return None
            return receiver, self.text(method, 128)
        return None

    def index(self, node: Any) -> Any | None:
        return node.child_by_field_name("object") if node.type == "element_reference" else None

    def _parts(self, node: Any) -> list[str | tuple[str, Any]]:
        out: list[str | tuple[str, Any]] = []
        for child in node.children:
            if child.type in ("string_content", "escape_sequence", "heredoc_content"):
                out.append(self.text(child, 512))
            elif child.type == "interpolation":
                out.append(("node", child))
        return out

    def _heredoc_body(self, start: Any) -> Any | None:
        """The body of a heredoc: the grammar writes it after the line that
        opens it, so the n-th opening is paired with the n-th body."""
        if self._heredocs is None:
            self._heredocs = {s.id: b for s, b in zip(self._heredoc_starts, self._heredoc_bodies)}
        return self._heredocs.get(start.id)

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        kind = node.type
        if kind in ("string", "subshell", "heredoc_body", "delimited_symbol", "bare_string"):
            return self._parts(node)
        if kind == "heredoc_beginning":
            body = self._heredoc_body(node)
            return self._parts(body) if body is not None else [""]
        if kind == "chained_string":
            out: list[str | tuple[str, Any]] = []
            for child in named(node):
                out.extend(self._parts(child))
            return out
        if kind == "simple_symbol":
            return [self.text(node, 512)[1:]]
        return None

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        # `%` formats its right side into its left, as `+` joins them.
        if op.type in ("+", "%"):
            return left, "+", right
        if op.type in ("||", "or", "&&", "and"):
            return left, "??", right
        return None

    def choice(self, node: Any) -> list[Any] | None:
        if node.type != "conditional":
            return None
        return [b for b in (node.child_by_field_name("consequence"), node.child_by_field_name("alternative")) if b is not None]

    def collection(self, node: Any) -> list[Any] | None:
        if node.type in ("array", "hash", "right_assignment_list", "string_array"):
            return named(node)
        return None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind in ("assignment", "operator_assignment"):
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "for":
            value = node.child_by_field_name("value")
            inner = named(value) if value is not None else []
            return [(node.child_by_field_name("pattern"), inner[0] if inner else None, True)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return":
            return None
        inner = named(node)
        if not inner:
            return None
        if inner[0].type == "argument_list":
            values = named(inner[0])
            return values[0] if values else None
        return inner[0]

    def expression_body(self, fn: Any) -> Any | None:
        """The value a method or block returns without `return`: its last statement."""
        body = fn.child_by_field_name("body")
        if body is not None and body.type in ("block", "do_block"):
            body = body.child_by_field_name("body")
        if body is None:
            return None
        if body.type in ("body_statement", "block_body"):
            statements = [c for c in named(body) if c.type not in ("heredoc_body", "rescue", "ensure", "else")]
            return statements[-1] if statements else None
        # An endless method, `def run(x) = expression`.
        return body if fn.type in self.functions else None

    def params(self, fn: Any) -> list[Param]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        out = []
        for child in named(params):
            if child.type == "identifier":
                out.append(Param(self.text(child, 128), "positional", ()))
            elif child.type in ("optional_parameter", "keyword_parameter", "splat_parameter", "hash_splat_parameter", "block_parameter"):
                name = child.child_by_field_name("name")
                if name is not None:
                    out.append(Param(self.text(name, 128), child.type, ()))
        return out

    def condition(self, node: Any) -> Any | None:
        if node.type in ("if", "unless", "elsif", "if_modifier", "unless_modifier", "while", "until"):
            return node.child_by_field_name("condition")
        return None

    def target_names(self, target: Any) -> list[str]:
        name = self.ident(target)
        if name is not None:
            return [name]
        if target.type in ("left_assignment_list", "destructured_left_assignment", "rest_assignment"):
            out: list[str] = []
            for child in named(target):
                out.extend(self.target_names(child))
            return out
        return []

    def method_name(self, node: Any) -> str | None:
        if node.type not in self.functions:
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        """A class's name. Called for every node as the file is walked, so it
        also records each heredoc's opening and body, in source order, and the
        handler of each tool class."""
        kind = node.type
        if kind == "heredoc_beginning":
            self._heredoc_starts.append(node)
            return None
        if kind == "heredoc_body":
            self._heredoc_bodies.append(node)
            return None
        if kind != "class":
            return None
        name = node.child_by_field_name("name")
        class_name = self.const_path(name) if name is not None else None
        superclass = node.child_by_field_name("superclass")
        base = self.const_path(named(superclass)[0]) if superclass is not None and named(superclass) else None
        framework = TOOL_BASES.get(base or "")
        if framework is not None and base is not None:
            self._tool_class(node, framework, base, class_name)
        return class_name

    def _tool_class(self, node: Any, framework: str, base: str, class_name: str | None) -> None:
        """The handler of a tool class: `def self.call`, or `def call` (in the
        class body or in `class << self`), read from the class body's own
        statements, so the file is read once whatever number of classes it holds."""
        body = node.child_by_field_name("body")
        if body is None:
            return
        tool = class_name
        found: list[Any] = []
        for child in named(body):
            if child.type in self.functions and self.method_name(child) == "call":
                found.append(child)
            elif child.type == "singleton_class":
                inner = child.child_by_field_name("body")
                for method in named(inner) if inner is not None else []:
                    if method.type == "method" and self.method_name(method) == "call":
                        found.append(method)
            elif child.type == "call" and child.child_by_field_name("receiver") is None and self._method_is(child, "tool_name"):
                arguments = child.child_by_field_name("arguments")
                values = named(arguments) if arguments is not None else []
                tool = self.literal(values[0], 80) if values else tool
        for fn in found:
            self.tool_methods.append((fn, framework, f"{base} subclass", tool))

    def _method_is(self, node: Any, name: str) -> bool:
        method = node.child_by_field_name("method")
        return method is not None and self.text(method, 64) == name


class RubyFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-RUBY-001",
        EVAL: "AAK-TAINT-RUBY-002",
        PATH: "AAK-TAINT-RUBY-003",
        HTTP: "AAK-TAINT-RUBY-004",
        SQL: "AAK-TAINT-RUBY-005",
    }
    # `File.expand_path(name, ROOT)` (and `File.realpath`, `Pathname#cleanpath`)
    # gives a normalised path; `start_with?` on one is a containment check.
    normalising = NORMALISING | frozenset({"expand_path", "realpath", "realdirpath", "absolute_path", "cleanpath"})
    starts_with = frozenset({"start_with?"})

    def kind(self, type_text: str, value_text: str) -> str | None:
        return None

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        assert isinstance(syn, RubySyntax)
        for fn, framework, shape, tool in syn.tool_methods:
            file.add(Entry(fn, _seeds(syn.params(fn)), EntryPoint(framework, shape, tool, int(fn.start_point[0]) + 1)))
        for node in file.calls:
            call = syn.call(node)
            if call is None or node.type != "call" or not call.lambdas:
                continue
            if call.name == "define_tool":
                shape = "define_tool"
            elif call.name == "define" and syn.const_path(call.receiver) == "MCP::Tool":
                shape = "MCP::Tool.define"
            else:
                continue
            fn = call.lambdas[0]
            tool = _keyword(syn, call, "name")
            file.add(Entry(fn, _seeds(syn.params(fn)), EntryPoint("mcp-ruby-sdk", shape, tool, int(node.start_point[0]) + 1)))

    # -- sinks, sanitizers and pass-throughs --------------------------------------

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        syn = unit.syntax
        assert isinstance(syn, RubySyntax)
        name, args = call.name, call.args
        bare = call.receiver is None
        cls = syn.const_path(call.receiver)
        if (call.receiver is None or call.receiver.type == "self") and name in unit.file.methods:
            return False  # the file's own method: followed one hop
        if name == "`":
            # Backticks and %x(): the command line is the string itself.
            parts = syn.string(node) or []
            unit._template(node, parts)
            unit.add_sink(node, SHELL, "backticks", [node])
            return True
        if name == "<<":
            # `buffer << value` appends to the buffer it is called on.
            unit.mutate(node, call)
            base = unit.base_name(call.receiver)
            vertex = unit.v(node)
            if vertex is not None:
                unit.built.add(vertex)
                if base is not None:
                    unit.bind_name(base, vertex)
            return True
        # Sanitizers and values that carry nothing.
        if bare and name in _CLEARS_BARE:
            return True
        if not bare and name in _NON_CARRY:
            return True
        if cls == "File" and name in ("basename", "extname"):
            unit.pass_through(node, args[:1], ALL & ~PATH)
            return True
        if (cls == "Shellwords" and name in ("escape", "shellescape", "join", "shelljoin")) or (not bare and cls is None and name == "shellescape"):
            unit.pass_through(node, args if cls == "Shellwords" else [call.receiver], ALL & ~SHELL)
            return True
        if not bare and name in _SQL_QUOTES:
            unit.pass_through(node, args, ALL & ~SQL)
            return True
        # RUBY-001: commands.
        if ((bare or cls in ("Kernel", "Process")) and name in _COMMANDS) or (cls == "Open3" and name in _OPEN3) or (
            cls == "IO" and name == "popen") or (cls == "PTY" and name == "spawn"):
            self._command(unit, node, args, f"{cls}.{name}" if cls else name)
            return True
        # RUBY-002: code evaluated, loaded or called by name.
        if name in _EVALS and args:
            unit.add_sink(node, EVAL, name, args[:1])
            return True
        if bare and name in _LOADS and args:
            unit.add_sink(node, EVAL, name, args[:1])
            return True
        if name in _SENDS and args:
            unit.add_sink(node, EVAL, name, args[:1])
            return True
        # RUBY-003: files.
        if cls in ("File", "IO") and args and (name in _FILE_ONE or name in _FILE_TWO):
            unit.add_sink(node, PATH, f"{cls}.{name}", _positional(args)[:2 if name in _FILE_TWO else 1])
            return True
        if cls == "FileUtils" and name in _FILEUTILS and args:
            unit.add_sink(node, PATH, f"FileUtils.{name}", _positional(args)[:2])
            return True
        if cls == "Dir" and name in _DIR_ONE and args:
            unit.add_sink(node, PATH, f"Dir.{name}", args[:1])
            return True
        if bare and name == "open" and args:
            unit.add_sink(node, PATH, "Kernel#open", args[:1])
            return True
        if (cls == "Pathname" and name == "new") or (bare and name == "Pathname") or (cls == "Rails" and name == "root"):
            self._file_value(unit, node, args)
            return True
        if not bare and cls is None and name in ("open", "read") and self._is_uri(syn, call.receiver):
            unit.add_sink(node, HTTP, f"URI#{name}", [call.receiver])
            return True
        if not bare and cls is None and name in _PATHNAME_METHODS:
            # A sink only when the receiver turns out to be a `Pathname`.
            unit.add_sink(node, PATH, f"Pathname#{name}", [call.receiver], need=FILE)
            return True
        # RUBY-004: outbound requests.
        if cls == "Net::HTTP" and name in _NET_HTTP and args:
            unit.add_sink(node, HTTP, f"Net::HTTP.{name}", args[:1])
            return True
        if cls == "URI" and name == "open" and args:
            unit.add_sink(node, HTTP, "URI.open", args[:1])
            return True
        if cls in _HTTP_CLIENTS and name in _HTTP_VERBS and args:
            url = _keyword_value(syn, args, "url")
            unit.add_sink(node, HTTP, f"{cls}.{name}", [url] if url is not None else _positional(args)[:1])
            return True
        if cls in ("RestClient::Request", "Typhoeus::Request") and name in ("execute", "new") and args:
            url = _keyword_value(syn, args, "url")
            unit.add_sink(node, HTTP, f"{cls}.{name}", [url] if url is not None else _positional(args)[:1])
            return True
        if cls == "URI" and name == "join" and args:
            self._uri_join(unit, node, args)
            return True
        # RUBY-005: SQL built from the argument.
        if not bare and name in _SQL_METHODS and args:
            unit.add_sink(node, SQL, f".{name}", args[:1], need=BUILT)
            unit.from_receiver(node, call)
            return True
        return self._passes(unit, node, call, cls, bare)

    def _passes(self, unit: Unit, node: Any, call: Call, cls: str | None, bare: bool) -> bool:
        name, args = call.name, call.args
        if bare and name in ("format", "sprintf"):
            _format(unit, node, args)
            return True
        if (bare and name in _PASSES_BARE) or (cls is not None and (cls, name) in _PASSES_STATIC):
            unit.pass_through(node, args)
            return True
        if not bare and cls is None and name in _MUTATORS:
            unit.mutate(node, call)
            return True
        if not bare and cls is None and name in _ARG_CARRY:
            unit.pass_through(node, [call.receiver, *args])
            return True
        return False

    def _file_value(self, unit: Unit, node: Any, args: list[Any]) -> None:
        vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
        if vertex is None:
            vertex = unit.graph.vertex()
            unit.set(node, vertex)
        unit.fileobj.add(vertex)

    def _is_uri(self, syn: RubySyntax, node: Any | None) -> bool:
        """`URI(x)` or `URI.parse(x)` written in place."""
        inner = syn.call(syn.unwrap(node)) if syn.unwrap(node) is not None else None
        if inner is None:
            return False
        return (inner.receiver is None and inner.name == "URI") or (syn.const_path(inner.receiver) == "URI" and inner.name == "parse")

    def _uri_join(self, unit: Unit, node: Any, args: list[Any]) -> None:
        """`URI.join(base, path)`: a fixed `scheme://host/` base leaves the rest only the path."""
        fixed = bool(FIXED_HOST_RE.match(unit.string_desc(args[0]))) if unit.syntax.literal(args[0]) is not None else False
        parts = [(unit.v(args[0]), ALL)] + [(unit.v(arg), ALL & ~HTTP if fixed else ALL) for arg in args[1:]]
        unit.join(node, parts, new=True)

    def _command(self, unit: Unit, node: Any, args: list[Any], label: str) -> None:
        """A command: the whole command line when it is one string, else its
        program when the program is not a literal, and the words after a
        shell's `-c` when it is a shell."""
        syn = unit.syntax
        items = _positional(args)
        first = syn.unwrap(items[0]) if items else None
        if first is not None and first.type == "hash":
            items = items[1:]  # the environment
        last = syn.unwrap(items[-1]) if items else None
        if last is not None and last.type == "hash":
            items = items[:-1]  # the options
        if not items:
            return
        if len(items) == 1:
            inner = syn.unwrap(items[0])
            listed = syn.collection(inner) if inner is not None and inner.type == "array" else None
            if listed is None:
                unit.add_sink(node, SHELL, label, items[:1])
                return
            items = listed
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


def _seeds(params: list[Param]) -> list[tuple[tuple[str, ...], ...] | None]:
    return [None if p.name in INJECTED or p.type == "block_parameter" else () for p in params]


def _positional(args: list[Any]) -> list[Any]:
    """The arguments that are not `key: value` options."""
    return [a for a in args if a.type != "pair"]


def _keyword_value(syn: Syntax, args: list[Any], key: str) -> Any | None:
    for arg in args:
        if arg.type == "pair":
            label = arg.child_by_field_name("key")
            if label is not None and syn.text(label, 64).strip(":\"' ") == key:
                return arg.child_by_field_name("value")
        elif arg.type == "hash":
            found = _keyword_value(syn, named(arg), key)
            if found is not None:
                return found
    return None


def _keyword(syn: Syntax, call: Call, key: str) -> str | None:
    value = _keyword_value(syn, call.args, key)
    return syn.literal(value, 80) if value is not None else None


def _format(unit: Unit, node: Any, args: list[Any]) -> None:
    """`format(fmt, ...)`: built from every argument; one placed after a fixed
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


FAMILY = RubyFamily()
SYNTAX = RubySyntax
