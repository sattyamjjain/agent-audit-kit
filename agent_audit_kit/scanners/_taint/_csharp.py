"""C# adapter for the taint engine.

Sources are the parameters of a tool handler:

  MCP C# SDK          a method with `[McpServerTool]`; a `RequestContext<...>`
                      parameter's `Params.Arguments`; the handler lambda of
                      `WithCallToolHandler((request, cancellationToken) => ...)`
                      (`request.Params.Arguments`)
  Semantic Kernel     a method with `[KernelFunction]`; a `KernelArguments`
                      parameter is the arguments as a whole

Parameters dependency injection fills in are not sources: `IMcpServer`,
`McpServer`, `Kernel`, `CancellationToken`, `HttpClient`, `ILogger`,
`ILoggerFactory`, `IServiceProvider`, `IProgress<...>`, and anything marked
`[FromServices]` or `[FromKeyedServices]`.

Sinks, each in its own rule: CSHARP-001 `Process.Start` and `ProcessStartInfo`
whose program is the argument, or a shell given `/c` or `-c` and the argument,
and CliWrap's `Cli.Wrap`; CSHARP-003 a path reaching `File`, `Directory`, a file
stream's constructor or a `FileInfo`; CSHARP-004 the URL of an `HttpClient`
call, an `HttpRequestMessage`, `WebRequest.Create` or a `WebClient` download;
CSHARP-005 SQL built from the argument for an ADO.NET command (`SqlCommand`,
`NpgsqlCommand` and the rest, or its `CommandText`) or Dapper, and the argument
in any form reaching EF Core's `ExecuteSqlRaw` or `FromSqlRaw`; CSHARP-006 the
argument deserialized by `BinaryFormatter` and the other formatters .NET calls
dangerous, by `JsonConvert` with `TypeNameHandling` on, or naming a type,
assembly or script to load (`Type.GetType`, `Assembly.Load*`,
`CSharpScript.EvaluateAsync`).
"""

from __future__ import annotations

import functools
import re
from typing import Any

from ._clike import BUILT, FILE, Call, Entry, Family, File, Param, Syntax, Unit, named
from ._core import ALL, DESER, HTTP, PATH, SHELL, SQL, EntryPoint

GRAMMAR = "tree-sitter-c-sharp"
SUFFIXES = (".cs",)

MARKER_RE = re.compile(r"\b(?:McpServerTool|KernelFunction)\b|\bWithCallToolHandler\b")

_INJECTED = frozenset({
    "IMcpServer", "McpServer", "Kernel", "CancellationToken", "HttpClient", "IHttpClientFactory",
    "ILogger", "ILoggerFactory", "IServiceProvider", "IProgress", "IConfiguration", "CultureInfo",
    "IFormatProvider",
})
_INJECTED_ATTRIBUTES = frozenset({"FromServices", "FromKeyedServices", "FromServicesAttribute", "FromKeyedServicesAttribute"})

_SHELLS = frozenset({
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "bash", "sh", "zsh",
    "/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/env",
})
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-Command", "-command", "-EncodedCommand", "/k", "/K"})

_FILE_ONE = frozenset({
    "ReadAllText", "ReadAllBytes", "ReadAllLines", "ReadLines", "WriteAllText", "WriteAllBytes",
    "WriteAllLines", "AppendAllText", "AppendAllLines", "Delete", "Open", "OpenRead", "OpenWrite",
    "OpenText", "Create", "CreateText", "AppendText", "ReadAllTextAsync", "ReadAllBytesAsync",
    "ReadAllLinesAsync", "WriteAllTextAsync", "WriteAllBytesAsync", "WriteAllLinesAsync",
    "AppendAllTextAsync", "AppendAllLinesAsync", "OpenHandle", "SetAttributes",
})
_DIRECTORY_ONE = frozenset({
    "Delete", "CreateDirectory", "GetFiles", "GetDirectories", "EnumerateFiles", "EnumerateDirectories",
    "GetFileSystemEntries", "EnumerateFileSystemEntries",
})
_TWO_PATHS = frozenset({"Copy", "Move", "Replace", "CreateSymbolicLink"})
_FILE_STREAMS = frozenset({"FileStream", "StreamReader", "StreamWriter"})
_FILE_INFO = frozenset({"FileInfo", "DirectoryInfo"})
_FILE_INFO_METHODS = frozenset({
    "Delete", "Open", "OpenRead", "OpenWrite", "OpenText", "CreateText", "AppendText", "Create",
    "MoveTo", "CopyTo", "Replace", "GetFiles", "EnumerateFiles", "GetDirectories", "EnumerateDirectories",
})
_HTTP_METHODS = frozenset({
    "GetAsync", "GetStringAsync", "GetByteArrayAsync", "GetStreamAsync", "PostAsync", "PutAsync",
    "DeleteAsync", "PatchAsync", "PostAsJsonAsync", "PutAsJsonAsync", "PatchAsJsonAsync",
    "GetFromJsonAsync", "DeleteFromJsonAsync",
    "DownloadString", "DownloadStringTaskAsync", "DownloadData", "DownloadDataTaskAsync",
    "DownloadFile", "DownloadFileTaskAsync", "UploadString", "UploadStringTaskAsync",
})
_SQL_COMMANDS = frozenset({
    "SqlCommand", "NpgsqlCommand", "MySqlCommand", "SqliteCommand", "OracleCommand", "OleDbCommand",
    "OdbcCommand", "SqlDataAdapter", "NpgsqlDataAdapter",
})
_EF_RAW = frozenset({"ExecuteSqlRaw", "ExecuteSqlRawAsync", "FromSqlRaw", "SqlQueryRaw"})
_DAPPER = frozenset({
    "Query", "QueryAsync", "QueryFirst", "QueryFirstAsync", "QueryFirstOrDefault",
    "QueryFirstOrDefaultAsync", "QuerySingle", "QuerySingleAsync", "QuerySingleOrDefault",
    "QuerySingleOrDefaultAsync", "QueryMultiple", "QueryMultipleAsync", "Execute", "ExecuteAsync",
    "ExecuteScalar", "ExecuteScalarAsync", "ExecuteReader", "ExecuteReaderAsync",
})
_FORMATTERS = ("BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter")
_TYPE_NAME_HANDLING_RE = re.compile(rb"TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b")

_CLEARS_STATIC = frozenset({
    ("int", "Parse"), ("long", "Parse"), ("short", "Parse"), ("double", "Parse"), ("decimal", "Parse"),
    ("float", "Parse"), ("bool", "Parse"), ("Int32", "Parse"), ("Int64", "Parse"), ("Guid", "Parse"),
    ("DateTime", "Parse"), ("DateTimeOffset", "Parse"), ("TimeSpan", "Parse"), ("Enum", "Parse"),
    ("Convert", "ToInt32"), ("Convert", "ToInt64"), ("Convert", "ToBoolean"), ("Convert", "ToDouble"),
    ("Convert", "ToDecimal"), ("string", "IsNullOrEmpty"), ("string", "IsNullOrWhiteSpace"),
    ("String", "IsNullOrEmpty"), ("String", "IsNullOrWhiteSpace"),
})
_NON_CARRY = frozenset({
    "Equals", "Contains", "ContainsKey", "StartsWith", "EndsWith", "IndexOf", "LastIndexOf",
    "CompareTo", "GetHashCode", "Any", "All", "Count", "Exists", "IsMatch", "GetInt32", "GetInt64",
    "GetBoolean", "GetDouble", "GetDecimal",
})
_CLEARS_PATH_STATIC = frozenset({("Path", "GetFileName"), ("Path", "GetFileNameWithoutExtension"), ("Path", "GetExtension")})
_PASSES_STATIC = frozenset({
    ("Path", "Combine"), ("Path", "Join"), ("Path", "GetFullPath"), ("Uri", "UnescapeDataString"),
    ("WebUtility", "UrlDecode"), ("WebUtility", "HtmlDecode"), ("HttpUtility", "UrlDecode"),
    ("Convert", "FromBase64String"), ("JsonSerializer", "Serialize"), ("Encoding", "GetString"),
})
_BUILT_STATIC = frozenset({
    ("string", "Format"), ("String", "Format"), ("string", "Concat"), ("String", "Concat"),
    ("string", "Join"), ("String", "Join"),
})
_PASS_CONSTRUCTORS = frozenset({"Uri", "MemoryStream", "List", "HashSet", "string", "String", "StringReader"})
_ARG_CARRY = frozenset({"GetString", "GetBytes", "Replace", "Concat", "Combine"})
_MUTATORS = frozenset({"Append", "AppendLine", "AppendFormat", "Add", "AddRange", "Insert", "Push", "Enqueue"})

_FRAMEWORK_NAMES = {"mcp-csharp-sdk": "MCP C# SDK", "semantic-kernel": "Semantic Kernel"}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


def _simple_type(text: str) -> str:
    head = text.split("<", 1)[0].strip().rstrip("?").strip()
    return head.rsplit(".", 1)[-1]


def load_parser() -> Any | None:
    try:
        import tree_sitter_c_sharp as grammar
        from tree_sitter import Language, Parser

        return Parser(Language(grammar.language()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str = "csharp") -> Any | None:
    return load_parser()


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR} {version(GRAMMAR)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


class CSharpSyntax(Syntax):
    lang = "C#"
    this_types = frozenset({"this", "this_expression"})
    functions = frozenset({"method_declaration", "constructor_declaration", "local_function_statement"})
    lambdas = frozenset({"lambda_expression", "anonymous_method_expression"})
    call_types = frozenset({"invocation_expression", "object_creation_expression", "implicit_object_creation_expression"})

    def _name(self, node: Any | None) -> str:
        if node is None:
            return ""
        if node.type == "generic_name":
            inner = named(node)
            return self.text(inner[0], 128) if inner else ""
        return self.text(node, 128)

    def _args(self, node: Any) -> list[Any]:
        found = node.child_by_field_name("arguments")
        if found is None:
            found = next((c for c in named(node) if c.type == "argument_list"), None)
        return [c for c in named(found) if c.type == "argument"] if found is not None else []

    def call_view(self, node: Any) -> Call | None:
        args = self._args(node)
        lambdas = [inner for inner in (self.unwrap(a) for a in args) if inner is not None and inner.type in self.lambdas]
        if node.type in ("object_creation_expression", "implicit_object_creation_expression"):
            kind = node.child_by_field_name("type")
            initializer: list[tuple[str, Any]] = []
            init = node.child_by_field_name("initializer")
            if init is None:
                init = next((c for c in named(node) if c.type == "initializer_expression"), None)
            extra: list[Any] = []
            if init is not None:
                for item in named(init):
                    if item.type == "assignment_expression":
                        left, right = item.child_by_field_name("left"), item.child_by_field_name("right")
                        if left is not None and right is not None:
                            initializer.append((self.text(left, 64), right))
                    else:
                        extra.append(item)
            name = _simple_type(self.text(kind, 200)) if kind is not None else ""
            return Call(None, name, args + extra, True, initializer, lambdas)
        fn = node.child_by_field_name("function")
        if fn is None:
            return None
        if fn.type == "member_access_expression":
            return Call(fn.child_by_field_name("expression"), self._name(fn.child_by_field_name("name")), args, lambdas=lambdas)
        if fn.type == "conditional_access_expression":
            binding = next((c for c in named(fn) if c.type == "member_binding_expression"), None)
            if binding is None:
                return None
            return Call(fn.child_by_field_name("condition"), self._name(binding.child_by_field_name("name")), args, lambdas=lambdas)
        if fn.type in ("identifier", "generic_name"):
            return Call(None, self._name(fn), args, lambdas=lambdas)
        return None

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_expression", "checked_expression"):
            inner = named(node)
            return inner[0] if inner else None
        if kind in ("argument", "await_expression"):
            inner = named(node)
            return inner[-1] if inner else None
        if kind == "cast_expression":
            return node.child_by_field_name("value")
        if kind == "postfix_unary_expression" and node.children and node.children[-1].type == "!":
            inner = named(node)
            return inner[0] if inner else None
        if kind == "interpolation":
            inner = [c for c in named(node) if c.type not in ("interpolation_brace", "interpolation_alignment_clause", "interpolation_format_clause")]
            return inner[0] if inner else None
        if kind == "array_creation_expression":
            return node.child_by_field_name("initializer") or next((c for c in named(node) if c.type == "initializer_expression"), None)
        if kind == "implicit_array_creation_expression":
            return next((c for c in named(node) if c.type == "initializer_expression"), None)
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type == "member_access_expression":
            obj = node.child_by_field_name("expression")
            if obj is None:
                return None
            return obj, self._name(node.child_by_field_name("name"))
        if node.type == "conditional_access_expression":
            binding = next((c for c in named(node) if c.type == "member_binding_expression"), None)
            obj = node.child_by_field_name("condition")
            if binding is None or obj is None:
                return None
            return obj, self._name(binding.child_by_field_name("name"))
        return None

    def index(self, node: Any) -> Any | None:
        return node.child_by_field_name("expression") if node.type == "element_access_expression" else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        kind = node.type
        if kind == "string_literal":
            return [self.text(c, 512) for c in node.children if c.type in ("string_literal_content", "escape_sequence")]
        if kind == "verbatim_string_literal":
            return [self.text(node, 514)[2:-1]]
        if kind == "raw_string_literal":
            return [self.text(c, 512) for c in node.children if c.type == "raw_string_content"]
        if kind == "interpolated_string_expression":
            out: list[str | tuple[str, Any]] = []
            for child in node.children:
                if child.type in ("string_content", "escape_sequence", "string_literal_content"):
                    out.append(self.text(child, 512))
                elif child.type == "interpolation":
                    out.append(("node", child))
            return out
        return None

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        return left, op.type, right

    def choice(self, node: Any) -> list[Any] | None:
        if node.type != "conditional_expression":
            return None
        return [b for b in (node.child_by_field_name("consequence"), node.child_by_field_name("alternative")) if b is not None]

    def collection(self, node: Any) -> list[Any] | None:
        if node.type in ("initializer_expression", "collection_expression"):
            return [c for c in named(node) if c.type != "assignment_expression"]
        return None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind == "variable_declarator":
            name = node.child_by_field_name("name")
            parts = named(node)
            value = parts[-1] if len(parts) > 1 and any(c.type == "=" for c in node.children) else None
            return [(name, value, False)]
        if kind == "assignment_expression":
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "foreach_statement":
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), True)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_statement":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        body = fn.child_by_field_name("body")
        if body is None:
            body = next((c for c in named(fn) if c.type == "arrow_expression_clause"), None)
        if body is None:
            return None
        if body.type == "arrow_expression_clause":
            inner = named(body)
            return inner[0] if inner else None
        if fn.type in self.lambdas and body.type != "block":
            return body
        return None

    def params(self, fn: Any) -> list[Param]:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        if params.type in ("implicit_parameter", "identifier"):
            return [Param(self.text(params, 128), "", ())]
        out = []
        for child in named(params):
            if child.type != "parameter":
                continue
            name = child.child_by_field_name("name")
            kind = child.child_by_field_name("type")
            attributes = tuple(
                self._name(attr.child_by_field_name("name"))
                for group in named(child) if group.type == "attribute_list"
                for attr in named(group) if attr.type == "attribute"
            )
            out.append(Param(self.text(name, 128) if name is not None else "", self.text(kind, 200) if kind is not None else "", attributes))
        return out

    def attributes_of(self, fn: Any) -> list[tuple[str, Any]]:
        return [
            (self.text(attr.child_by_field_name("name"), 200), attr)
            for group in named(fn) if group.type == "attribute_list"
            for attr in named(group) if attr.type == "attribute" and attr.child_by_field_name("name") is not None
        ]

    def attribute_value(self, attribute: Any, key: str | None) -> str | None:
        """`Name = "x"` for a key, or the first positional literal for None."""
        args = next((c for c in named(attribute) if c.type == "attribute_argument_list"), None)
        for arg in named(args) if args is not None else []:
            parts = named(arg)
            # tree-sitter-c-sharp 0.24 writes `Name = "x"` as a `name` field and
            # the value; 0.23 as one assignment expression.
            label = arg.child_by_field_name("name")
            if label is not None:
                if key is not None and self.text(label, 64) == key:
                    return self.literal(parts[-1], 80)
                continue
            if len(parts) != 1:
                continue
            if parts[0].type == "assignment_expression":
                left = parts[0].child_by_field_name("left")
                if key is not None and left is not None and self.text(left, 64) == key:
                    return self.literal(parts[0].child_by_field_name("right"), 80)
            elif key is None:
                return self.literal(parts[0], 80)
        return None

    def condition(self, node: Any) -> Any | None:
        return node.child_by_field_name("condition") if node.type == "if_statement" else None

    def target_names(self, target: Any) -> list[str]:
        name = self.ident(target)
        return [name] if name is not None else []

    def method_name(self, node: Any) -> str | None:
        if node.type not in ("method_declaration", "local_function_statement"):
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        if node.type not in ("class_declaration", "record_declaration", "struct_declaration", "interface_declaration"):
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "using_directive":
            return None
        alias = node.child_by_field_name("name")
        target = next((c for c in named(node) if c.type in ("qualified_name", "identifier") and (alias is None or c.id != alias.id)), None)
        if target is None:
            return None
        dotted = self.text(target, 300).replace(" ", "")
        if alias is not None:
            return [(self.text(alias, 128), dotted)]
        return [("*", dotted)]

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        if node.type != "variable_declaration":
            return None
        kind = node.child_by_field_name("type")
        type_text = self.text(kind, 200) if kind is not None else ""
        out = []
        for child in named(node):
            if child.type == "variable_declarator":
                name = child.child_by_field_name("name")
                parts = named(child)
                value = parts[-1] if len(parts) > 1 else None
                if name is not None:
                    out.append((self.text(name, 128), type_text, value))
        return out


class CSharpFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-CSHARP-001",
        PATH: "AAK-TAINT-CSHARP-003",
        HTTP: "AAK-TAINT-CSHARP-004",
        SQL: "AAK-TAINT-CSHARP-005",
        DESER: "AAK-TAINT-CSHARP-006",
    }

    def kind(self, type_text: str, value_text: str) -> str | None:
        both = f"{type_text} {value_text}"
        if "ProcessStartInfo" in both:
            return "psi"
        if any(name in both for name in _FORMATTERS):
            return "formatter"
        if any(name in both for name in _SQL_COMMANDS) or "DbCommand" in both:
            return "sqlcommand"
        return None

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        assert isinstance(syn, CSharpSyntax)
        for fns in file.methods.values():
            for fn in fns:
                self._attributed(file, syn, fn)
        for node in file.calls:
            call = syn.call(node)
            if call is None or call.name != "WithCallToolHandler" or not call.lambdas:
                continue
            fn = call.lambdas[0]
            params = syn.params(fn)
            if params:
                seeds: list[tuple[tuple[str, ...], ...] | None] = [(("Params", "Arguments"),)] + [None] * (len(params) - 1)
                file.add(Entry(fn, seeds, EntryPoint("mcp-csharp-sdk", "WithCallToolHandler", None, int(node.start_point[0]) + 1)))

    def _attributed(self, file: File, syn: CSharpSyntax, fn: Any) -> None:
        for name, attribute in syn.attributes_of(fn):
            simple = _simple_type(name)
            if simple.endswith("Attribute"):
                simple = simple[: -len("Attribute")]
            if simple == "McpServerTool":
                framework, shape, tool = "mcp-csharp-sdk", "[McpServerTool]", syn.attribute_value(attribute, "Name")
            elif simple == "KernelFunction":
                framework, shape, tool = "semantic-kernel", "[KernelFunction]", syn.attribute_value(attribute, None)
            else:
                continue
            seeds: list[tuple[tuple[str, ...], ...] | None] = []
            for param in syn.params(fn):
                kind = _simple_type(param.type)
                if kind in _INJECTED or set(param.annotations) & _INJECTED_ATTRIBUTES:
                    seeds.append(None)
                elif kind == "RequestContext":
                    seeds.append((("Params", "Arguments"),))
                elif kind == "CallToolRequestParams":
                    seeds.append((("Arguments",),))
                else:
                    seeds.append(())
            file.add(Entry(fn, seeds, EntryPoint(framework, shape, tool or syn.method_name(fn), int(fn.start_point[0]) + 1)))
            return

    # -- sinks ----------------------------------------------------------------------

    def _class(self, unit: Unit, call: Call) -> str | None:
        if call.new:
            return call.name
        if call.receiver is None:
            for last in _static_classes(unit.file):
                if call.name in _STATIC_MEMBERS[last]:
                    return last
            return None
        dotted = unit.syntax.dotted(call.receiver)
        if dotted is not None:
            last = dotted.rsplit(".", 1)[-1]
            if last[:1].isupper() or last in ("string", "int", "long", "short", "double", "decimal", "float", "bool"):
                return last
        receiver = unit.syntax.unwrap(call.receiver)
        if receiver is not None and receiver.type == "predefined_type":
            return unit.syntax.text(receiver, 16)
        return None

    def _is_kind(self, unit: Unit, node: Any | None, kind: str, ctor: frozenset[str] | tuple[str, ...]) -> bool:
        syn = unit.syntax
        node = syn.unwrap(node)
        if node is None:
            return False
        name = syn.ident(node)
        if name is not None:
            return unit.file.kinds.get(name) == kind
        inner = syn.call(node)
        return inner is not None and inner.new and inner.name in ctor

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        cls = self._class(unit, call)
        name, args = call.name, call.args
        # C# properties are PascalCase, so a receiver that reads like a class
        # (`Http.GetAsync`) may be an instance: the instance sinks take any receiver.
        instance = not call.new and call.receiver is not None
        if cls is not None and ((cls, name) in _CLEARS_STATIC or cls == "Math"):
            return True
        if instance and name in _NON_CARRY:
            return True
        if cls is not None and (cls, name) in _CLEARS_PATH_STATIC:
            unit.pass_through(node, args[:1], ALL & ~PATH)
            return True
        # CSHARP-001
        if cls == "Process" and name == "Start" and args:
            if len(args) == 1 and (self._is_kind(unit, args[0], "psi", ("ProcessStartInfo",))):
                return True
            self._command(unit, node, args[0], args[1] if len(args) > 1 else None, "Process.Start")
            return True
        if call.new and name == "ProcessStartInfo":
            init = dict(call.initializer)
            program = args[0] if args else init.get("FileName")
            arguments = args[1] if len(args) > 1 else init.get("Arguments")
            if program is not None:
                self._command(unit, node, program, arguments, "ProcessStartInfo")
            return True
        if cls == "Cli" and name == "Wrap" and args:
            unit.add_sink(node, SHELL, "Cli.Wrap", args[:1])
            return True
        # CSHARP-003
        if cls in ("File", "Directory") and args and (name in _TWO_PATHS or name in (_FILE_ONE if cls == "File" else _DIRECTORY_ONE)):
            unit.add_sink(node, PATH, f"{cls}.{name}", args[:2] if name in _TWO_PATHS else args[:1])
            return True
        if call.new and name in _FILE_STREAMS and args:
            unit.add_sink(node, PATH, f"new {name}", args[:1])
            return True
        if call.new and name in _FILE_INFO:
            vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args[:1]), new=True)
            if vertex is None:
                vertex = unit.graph.vertex()
                unit.set(node, vertex)
            unit.fileobj.add(vertex)
            return True
        if instance and name in _FILE_INFO_METHODS:
            # A sink only when the receiver turns out to be a `FileInfo` or `DirectoryInfo`.
            unit.add_sink(node, PATH, f"FileInfo.{name}", [call.receiver], need=FILE)
            return True
        # CSHARP-004
        if instance and name in _HTTP_METHODS and args:
            unit.add_sink(node, HTTP, f"HttpClient.{name}" if name.endswith("Async") and "Download" not in name and "Upload" not in name else f"WebClient.{name}", args[:1])
            return True
        if call.new and name == "HttpRequestMessage" and len(args) >= 2:
            unit.add_sink(node, HTTP, "new HttpRequestMessage", args[1:2])
            return True
        if cls in ("WebRequest", "HttpWebRequest") and name in ("Create", "CreateHttp") and args:
            unit.add_sink(node, HTTP, f"{cls}.{name}", args[:1])
            return True
        # CSHARP-005
        if call.new and name in _SQL_COMMANDS:
            text = dict(call.initializer).get("CommandText")
            unit.add_sink(node, SQL, f"new {name}", [args[0] if args else text], need=BUILT)
            return True
        if instance and name in _EF_RAW and args:
            unit.add_sink(node, SQL, name, args[:1])
            unit.from_receiver(node, call)
            return True
        if instance and name in _DAPPER and args:
            unit.add_sink(node, SQL, f"Dapper {name}", args[:1], need=BUILT)
            return True
        # CSHARP-006
        if instance and name == "Deserialize" and args and self._is_kind(unit, call.receiver, "formatter", _FORMATTERS):
            unit.add_sink(node, DESER, "Formatter.Deserialize", args[:1])
            return True
        if cls == "JsonConvert" and name == "DeserializeObject" and args and _type_name_handling(unit.file):
            unit.add_sink(node, DESER, "JsonConvert.DeserializeObject (TypeNameHandling)", args[:1])
            return True
        if args and ((cls == "Type" and name == "GetType") or (cls == "Assembly" and name in ("Load", "LoadFrom", "LoadFile", "UnsafeLoadFrom"))
                     or (cls == "CSharpScript" and name in ("EvaluateAsync", "RunAsync", "Create"))):
            unit.add_sink(node, DESER, f"{cls}.{name}", args[:1])
            return True
        return self._passes(unit, node, call, cls, instance)

    def _passes(self, unit: Unit, node: Any, call: Call, cls: str | None, instance: bool) -> bool:
        name, args = call.name, call.args
        if cls is not None and (cls, name) in _BUILT_STATIC:
            vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
            if vertex is not None:
                unit.built.add(vertex)
            return True
        if call.new and name == "StringBuilder":
            vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
            if vertex is None:
                vertex = unit.graph.vertex()
                unit.set(node, vertex)
            unit.built.add(vertex)
            return True
        if (cls is not None and (cls, name) in _PASSES_STATIC) or (call.new and name in _PASS_CONSTRUCTORS):
            unit.pass_through(node, args)
            return True
        if instance and name in ("TryGetValue", "TryGetProperty"):
            receiver = unit.v(call.receiver)
            for arg in args[1:]:
                for out_name in _out_names(unit, arg):
                    unit.bind_name(out_name, receiver)
            return True
        if instance and name in _MUTATORS:
            unit.mutate(node, call)
            return True
        if instance and name in _ARG_CARRY:
            unit.pass_through(node, [call.receiver, *args])
            return True
        return False

    def _command(self, unit: Unit, node: Any, program: Any, arguments: Any | None, label: str) -> None:
        literal = unit.syntax.literal(program)
        dangerous: list[Any] = []
        if literal is None:
            dangerous.append(program)
        elif literal.strip().lower() in _SHELLS and arguments is not None:
            tokens = unit.string_desc(arguments).replace('"', " ").replace("'", " ").split()
            if any(token in _SHELL_FLAGS for token in tokens[:2]):
                dangerous.append(arguments)
        unit.add_sink(node, SHELL, label, dangerous)

    def assigned(self, unit: Unit, target: Any, value: Any) -> None:
        """`psi.FileName = ...`, `psi.Arguments = ...` and `cmd.CommandText = ...`
        set after the object was made."""
        syn = unit.syntax
        target = syn.unwrap(target)
        if target is None:
            return
        name = syn.ident(target)
        if name is not None:
            created = syn.call(syn.unwrap(value)) if syn.unwrap(value) is not None else None
            if created is not None and created.new and created.name == "ProcessStartInfo":
                init = dict(created.initializer)
                program = created.args[0] if created.args else init.get("FileName")
                literal = syn.literal(program) if program is not None else None
                if literal is not None:
                    unit.state.setdefault("psi_program", {}).setdefault(name, set()).add(literal)
            return
        member = syn.member(target)
        if member is None:
            return
        base = syn.ident(syn.unwrap(member[0]))
        if base is None:
            return
        kind = unit.file.kinds.get(base)
        if kind == "psi" and member[1] == "FileName":
            literal = syn.literal(value)
            if literal is None:
                unit.add_sink(value, SHELL, "ProcessStartInfo.FileName", [value])
            else:
                unit.state.setdefault("psi_program", {}).setdefault(base, set()).add(literal)
        elif kind == "psi" and member[1] == "Arguments":
            unit.state.setdefault("psi_arguments", []).append((base, value))
        elif member[1] == "CommandText":
            unit.add_sink(value, SQL, "DbCommand.CommandText", [value], need=BUILT)

    def finish(self, unit: Unit) -> None:
        programs = unit.state.get("psi_program", {})
        for base, value in unit.state.get("psi_arguments", []):
            # Flow-insensitive, like names: any shell the variable is ever given counts.
            if any(program.strip().lower() in _SHELLS for program in programs.get(base, ())):
                tokens = unit.string_desc(value).replace('"', " ").replace("'", " ").split()
                if any(token in _SHELL_FLAGS for token in tokens[:2]):
                    unit.add_sink(value, SHELL, "ProcessStartInfo.Arguments", [value])


def _out_names(unit: Unit, arg: Any) -> list[str]:
    """`out var x` / `out string x` / `out x` in an argument."""
    syn = unit.syntax
    if not any(child.type == "out" for child in arg.children):
        return []
    inner = syn.unwrap(arg)
    name = syn.ident(inner)
    if name is not None:
        return [name]
    if inner is not None and inner.type == "declaration_expression":
        found = inner.child_by_field_name("name") or next((c for c in named(inner)[::-1] if c.type == "identifier"), None)
        return [syn.text(found, 128)] if found is not None else []
    return []


# What `using static System.IO.File;` and the like let a file call bare.
_STATIC_MEMBERS = {
    "File": _FILE_ONE | _TWO_PATHS,
    "Directory": _DIRECTORY_ONE | _TWO_PATHS,
    "Process": frozenset({"Start"}),
    "Path": frozenset({"Combine", "Join", "GetFullPath", "GetFileName"}),
}


def _static_classes(file: File) -> tuple[str, ...]:
    """The sink classes the file's `using` directives name, read once per file."""
    found = getattr(file, "_static_classes", None)
    if found is None:
        found = tuple(sorted({t.rsplit(".", 1)[-1] for t in file.wildcards} & set(_STATIC_MEMBERS)))
        setattr(file, "_static_classes", found)
    return found  # type: ignore[no-any-return]


def _type_name_handling(file: File) -> bool:
    found = getattr(file, "_type_name_handling", None)
    if found is None:
        found = _TYPE_NAME_HANDLING_RE.search(file.src) is not None
        setattr(file, "_type_name_handling", found)
    return bool(found)


FAMILY = CSharpFamily()
SYNTAX = CSharpSyntax
