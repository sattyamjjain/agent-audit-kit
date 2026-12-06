"""Java and Kotlin adapter for the taint engine.

Sources are the parameters of a tool handler, recognised by how a framework
declares it:

  Spring AI            a method annotated `@Tool` imported from
                       `org.springframework.ai.tool.annotation`
  LangChain4j          a method annotated `@Tool` imported from `dev.langchain4j.agent.tool`
  Spring AI MCP        a method annotated `@McpTool`: its parameters, and
                       `request.arguments()` of a `CallToolRequest` parameter
  MCP Java SDK         the handler lambda of `SyncToolSpecification` /
                       `AsyncToolSpecification`: `.callHandler((exchange, request) -> ...)`
                       (`request.arguments()`), and the older two-argument
                       constructor's `(exchange, arguments) -> ...` (the whole map)
  MCP Kotlin SDK       `addTool(...) { request -> ... }` in a file importing
                       `io.modelcontextprotocol.kotlin`: `request.arguments` and
                       `request.params.arguments`

Parameters a framework injects are not sources: `ToolContext`, the MCP
exchanges and request contexts, `McpMeta`, `McpTransportContext`, a
`@McpProgressToken` or `@ToolMemoryId` parameter.

Sinks (Java APIs, called the same way from Kotlin), each in its own rule:
JVM-001 a command run through `Runtime.exec` or `ProcessBuilder` whose program
is the argument, or a shell given `-c` and the argument; JVM-003 a path reaching
`java.nio.file.Files`, a file stream's constructor or a `File`/`Path` method
that reads or writes; JVM-004 the URL of `URL.openConnection`,
`HttpRequest.newBuilder`, a `.uri(...)` builder, RestTemplate or a Ktor client;
JVM-005 SQL built from the argument and run by JDBC, JdbcTemplate, JdbcClient
or JPA; JVM-006 the argument deserialized (`ObjectInputStream`, XStream,
Jackson with default typing on) or naming a class or script to load
(`Class.forName`, `loadClass`, a `ScriptEngine.eval`, a SpEL
`parseExpression`). AAK-SPRING-AI-FILTER-EXPR-001 reports the argument used as a
Spring AI vector-store filter expression, or as a key of
`FilterExpressionBuilder`.
"""

from __future__ import annotations

import functools
import re
from typing import Any

from ._clike import (
    BUILT,
    FILE,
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
from ._core import ALL, DESER, EVAL, HTTP, PATH, SHELL, SQL, EntryPoint

GRAMMARS = {"java": "tree-sitter-java", "kotlin": "tree-sitter-kotlin"}
SUFFIXES = {".java": "java", ".kt": "kotlin", ".kts": "kotlin"}

# A file is parsed only when it holds one of these.
MARKER_RE = re.compile(
    r"@(?:[\w.]*\.)?(?:Tool|McpTool)\b|ToolSpecification\b|\bcallHandler\b|\baddTool\b"
)

_SPRING_TOOL = "org.springframework.ai.tool.annotation"
_LANGCHAIN_TOOL = "dev.langchain4j.agent.tool"
_INJECTED = frozenset({
    "ToolContext", "McpSyncServerExchange", "McpAsyncServerExchange", "McpSyncRequestContext",
    "McpAsyncRequestContext", "McpTransportContext", "McpMeta", "ServerSession",
})
_INJECTED_ANNOTATIONS = frozenset({"McpProgressToken", "ToolMemoryId"})

_SHELLS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/bash",
    "/usr/bin/env", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-Command", "-command", "-EncodedCommand"})

_FILES_ONE = frozenset({
    "readString", "readAllBytes", "readAllLines", "lines", "newBufferedReader", "newInputStream",
    "newOutputStream", "newBufferedWriter", "newByteChannel", "write", "writeString", "delete",
    "deleteIfExists", "createFile", "createDirectory", "createDirectories", "list", "walk",
    "newDirectoryStream", "setPosixFilePermissions", "setAttribute", "setLastModifiedTime",
})
_FILES_TWO = frozenset({"copy", "move", "createLink", "createSymbolicLink"})
_FILE_STREAMS = frozenset({
    "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile",
    "ZipFile", "JarFile",
})
# Methods that read, write or remove the file a `File` or `Path` value names.
_FILE_METHODS = frozenset({
    "readText", "writeText", "appendText", "readBytes", "writeBytes", "appendBytes", "readLines",
    "forEachLine", "useLines", "bufferedReader", "bufferedWriter", "inputStream", "outputStream",
    "reader", "writer", "printWriter", "delete", "deleteRecursively", "createNewFile", "mkdir",
    "mkdirs", "renameTo", "copyTo", "copyRecursively", "listFiles", "deleteOnExit",
    "deleteIfExists", "deleteExisting", "createDirectories", "createFile",
})
# Methods on a `File` or `Path` value that return another one.
_FILE_CHAIN = frozenset({
    "resolve", "resolveSibling", "normalize", "toAbsolutePath", "toPath", "toFile",
    "getAbsoluteFile", "getCanonicalFile", "toRealPath", "absoluteFile", "canonicalFile",
    "getParentFile", "getParent", "parent", "absolute",
})
_FILE_SOURCES = frozenset({("Paths", "get"), ("Path", "of")})
_FILE_VALUE_RE = re.compile(r"\s*(?:new\s+)?(?:Paths\s*\.\s*get|Path\s*\.\s*of|File|Path)\s*\(")

_REST_TEMPLATE = frozenset({
    "getForObject", "getForEntity", "postForObject", "postForEntity", "postForLocation",
    "patchForObject", "headForHeaders", "optionsForAllow",
})
_KTOR_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request", "prepareGet", "preparePost"})

# SQL methods that count a query only when it was built (concatenation,
# template, String.format, StringBuilder).
_SQL_METHODS = frozenset({
    "query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForStream",
    "execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch",
    "prepareStatement", "prepareCall", "createQuery", "createNativeQuery", "sql",
})
_SQL_UPDATE = frozenset({"update", "batchUpdate"})
_SQL_RECEIVER_RE = re.compile(r"(?i)jdbc|template|stmt|statement")

_FILTER_KEYS = frozenset({"eq", "ne", "gt", "gte", "lt", "lte", "in", "nin", "isNull", "isNotNull"})

# Results that are numbers, booleans or parsed values: nothing reaches a sink through them.
_CLEARS_STATIC = frozenset({
    ("Integer", "parseInt"), ("Integer", "valueOf"), ("Long", "parseLong"), ("Long", "valueOf"),
    ("Short", "parseShort"), ("Double", "parseDouble"), ("Double", "valueOf"), ("Float", "parseFloat"),
    ("Boolean", "parseBoolean"), ("Boolean", "valueOf"), ("UUID", "fromString"), ("Objects", "hash"),
    ("LocalDate", "parse"), ("LocalDateTime", "parse"), ("Instant", "parse"), ("Duration", "parse"),
})
_NON_CARRY = frozenset({
    "toInt", "toLong", "toDouble", "toFloat", "toShort", "toByte", "toBoolean", "toIntOrNull",
    "toLongOrNull", "toDoubleOrNull", "toFloatOrNull", "toBigDecimal", "toBigInteger",
    "length", "size", "isEmpty", "isBlank", "isNotEmpty", "isNotBlank", "isNullOrEmpty",
    "isNullOrBlank", "equals", "equalsIgnoreCase", "contains", "containsKey", "containsValue",
    "startsWith", "endsWith", "matches", "hashCode", "compareTo", "indexOf", "lastIndexOf",
    "exists", "isFile", "isDirectory", "count", "any", "all", "none",
})
_CLEARS_PATH = frozenset({"getFileName", "getName", "name", "fileName", "nameWithoutExtension"})
_PASSES_STATIC = frozenset({
    ("String", "valueOf"), ("String", "copyValueOf"), ("Objects", "requireNonNull"),
    ("Objects", "requireNonNullElse"), ("Objects", "toString"), ("Optional", "of"),
    ("Optional", "ofNullable"), ("List", "of"), ("Set", "of"), ("Arrays", "asList"),
    ("Collections", "singletonList"), ("Stream", "of"), ("URI", "create"), ("URLDecoder", "decode"),
})
_BUILT_STATIC = frozenset({("String", "format"), ("String", "join"), ("MessageFormat", "format")})
_KOTLIN_PASSES = frozenset({
    "listOf", "arrayOf", "mutableListOf", "arrayListOf", "setOf", "mutableSetOf",
    "requireNotNull", "checkNotNull", "buildList",
})
_PASS_CONSTRUCTORS = frozenset({
    "String", "URL", "URI", "ByteArrayInputStream", "StringReader", "InputStreamReader",
})
_BUILT_CONSTRUCTORS = frozenset({"StringBuilder", "StringBuffer"})
_ARG_CARRY = frozenset({
    "decode", "readTree", "readValue", "convertValue", "fromJson", "writeValueAsString", "toJson",
    "concat", "plus", "orElse", "replace", "replaceAll", "replaceFirst", "formatted",
})
_MUTATORS = frozenset({"append", "add", "addAll", "put", "putAll", "insert", "push", "offer", "addFirst", "addLast"})
_ELEMENT_CALLS = frozenset({"listOf", "arrayOf", "mutableListOf", "arrayListOf", "of", "asList"})

_FRAMEWORK_NAMES = {
    "spring-ai": "Spring AI",
    "langchain4j": "LangChain4j",
    "spring-ai-mcp": "Spring AI MCP",
    "mcp-java-sdk": "MCP Java SDK",
    "mcp-kotlin-sdk": "MCP Kotlin SDK",
}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


def _simple_type(text: str) -> str:
    """`Map<String, Object>` -> `Map`; `McpServerFeatures.SyncToolSpecification` -> `SyncToolSpecification`."""
    head = text.split("<", 1)[0].strip().rstrip("?").strip()
    return head.rsplit(".", 1)[-1]


# -- grammars -------------------------------------------------------------------


def load_parser(lang: str) -> Any | None:
    """A parser for "java" or "kotlin", or None when the grammar is absent or
    this py-tree-sitter cannot load it."""
    try:
        import importlib

        from tree_sitter import Language, Parser

        grammar = importlib.import_module("tree_sitter_java" if lang == "java" else "tree_sitter_kotlin")
        return Parser(Language(grammar.language()))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(lang: str) -> Any | None:
    return load_parser(lang)


def grammar_version(lang: str) -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMARS[lang]} {version(GRAMMARS[lang])}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


# -- Java -----------------------------------------------------------------------


class JavaSyntax(Syntax):
    lang = "Java"
    this_types = frozenset({"this"})
    functions = frozenset({"method_declaration", "constructor_declaration"})
    lambdas = frozenset({"lambda_expression"})
    call_types = frozenset({"method_invocation", "object_creation_expression"})

    def call_view(self, node: Any) -> Call | None:
        args_node = node.child_by_field_name("arguments")
        args = named(args_node) if args_node is not None else []
        lambdas = [arg for arg in args if arg.type == "lambda_expression"]
        if node.type == "object_creation_expression":
            kind = node.child_by_field_name("type")
            return Call(None, _simple_type(self.text(kind, 200)) if kind is not None else "", args, True, lambdas=lambdas)
        name = node.child_by_field_name("name")
        if name is None:
            return None
        return Call(node.child_by_field_name("object"), self.text(name, 128), args, lambdas=lambdas)

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind == "parenthesized_expression":
            inner = named(node)
            return inner[0] if inner else None
        if kind == "cast_expression":
            return node.child_by_field_name("value")
        if kind == "array_creation_expression":
            return node.child_by_field_name("value")
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type != "field_access":
            return None
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("field")
        return (obj, self.text(prop, 64)) if obj is not None and prop is not None else None

    def index(self, node: Any) -> Any | None:
        return node.child_by_field_name("array") if node.type == "array_access" else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        if node.type not in ("string_literal", "text_block"):
            return None
        return [
            self.text(child, 512) for child in node.children
            if child.type in ("string_fragment", "escape_sequence", "multiline_string_fragment")
        ]

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        return left, op.type, right

    def choice(self, node: Any) -> list[Any] | None:
        if node.type != "ternary_expression":
            return None
        return [b for b in (node.child_by_field_name("consequence"), node.child_by_field_name("alternative")) if b is not None]

    def collection(self, node: Any) -> list[Any] | None:
        return named(node) if node.type == "array_initializer" else None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind == "variable_declarator":
            return [(node.child_by_field_name("name"), node.child_by_field_name("value"), False)]
        if kind == "assignment_expression":
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "enhanced_for_statement":
            return [(node.child_by_field_name("name"), node.child_by_field_name("value"), True)]
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_statement":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        if fn.type != "lambda_expression":
            return None
        body = fn.child_by_field_name("body")
        return body if body is not None and body.type != "block" else None

    def params(self, fn: Any) -> list[Param]:
        if fn.type == "lambda_expression":
            params = fn.child_by_field_name("parameters")
            if params is None:
                return []
            if params.type == "identifier":
                return [Param(self.text(params, 128), "", ())]
            out = []
            for child in named(params):
                if child.type == "identifier":
                    out.append(Param(self.text(child, 128), "", ()))
                elif child.type in ("formal_parameter", "spread_parameter"):
                    out.append(self._param(child))
            return out
        params = fn.child_by_field_name("parameters")
        if params is None:
            return []
        return [self._param(child) for child in named(params) if child.type in ("formal_parameter", "spread_parameter")]

    def _param(self, node: Any) -> Param:
        name = node.child_by_field_name("name")
        if name is None:
            declarator = next((c for c in named(node) if c.type == "variable_declarator"), None)
            name = declarator.child_by_field_name("name") if declarator is not None else None
        kind = node.child_by_field_name("type")
        if kind is None:
            kind = next((c for c in named(node) if c.type.endswith("type") or c.type == "type_identifier"), None)
        annotations: list[str] = []
        for child in named(node):
            if child.type == "modifiers":
                annotations.extend(self.annotation_names(child))
        return Param(self.text(name, 128) if name is not None else "", _simple_type(self.text(kind, 200)) if kind is not None else "", tuple(annotations))

    def annotation_names(self, modifiers: Any) -> list[str]:
        out = []
        for child in named(modifiers):
            if child.type in ("annotation", "marker_annotation"):
                name = child.child_by_field_name("name")
                if name is not None:
                    out.append(self.text(name, 200))
        return out

    def annotations_of(self, fn: Any) -> list[tuple[str, Any]]:
        """(name, annotation node) for each annotation on a method."""
        out = []
        for child in named(fn):
            if child.type == "modifiers":
                for item in named(child):
                    if item.type in ("annotation", "marker_annotation"):
                        name = item.child_by_field_name("name")
                        if name is not None:
                            out.append((self.text(name, 200), item))
        return out

    def annotation_value(self, annotation: Any, key: str) -> str | None:
        args = annotation.child_by_field_name("arguments")
        if args is None:
            return None
        for pair in named(args):
            if pair.type == "element_value_pair":
                k = pair.child_by_field_name("key")
                if k is not None and self.text(k, 32) == key:
                    return self.literal(pair.child_by_field_name("value"), 80)
        return None

    def condition(self, node: Any) -> Any | None:
        return node.child_by_field_name("condition") if node.type == "if_statement" else None

    def target_names(self, target: Any) -> list[str]:
        name = self.ident(target)
        return [name] if name is not None else []

    def method_name(self, node: Any) -> str | None:
        if node.type != "method_declaration":
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        if node.type not in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "import_declaration":
            return None
        path = next((c for c in named(node) if c.type in ("scoped_identifier", "identifier")), None)
        if path is None:
            return None
        dotted = self.text(path, 300).replace(" ", "")
        if any(c.type == "asterisk" for c in named(node)):
            return [("*", dotted)]
        return [(dotted.rsplit(".", 1)[-1], dotted)]

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        if node.type not in ("local_variable_declaration", "field_declaration"):
            return None
        kind = node.child_by_field_name("type")
        type_text = self.text(kind, 200) if kind is not None else ""
        out = []
        for child in named(node):
            if child.type == "variable_declarator":
                name = child.child_by_field_name("name")
                if name is not None:
                    out.append((self.text(name, 128), type_text, child.child_by_field_name("value")))
        return out


# -- Kotlin ---------------------------------------------------------------------

_KT_NAME_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


class KotlinSyntax(Syntax):
    lang = "Kotlin"
    this_types = frozenset({"this_expression"})
    functions = frozenset({"function_declaration", "secondary_constructor"})
    lambdas = frozenset({"lambda_literal", "anonymous_function"})
    call_types = frozenset({"call_expression"})

    def call_view(self, node: Any) -> Call | None:
        parts = named(node)
        if not parts:
            return None
        callee = parts[0]
        args: list[Any] = []
        lambdas: list[Any] = []
        for part in parts[1:]:
            if part.type == "value_arguments":
                for arg in named(part):
                    args.append(arg)
                    inner = self.unwrap(arg)
                    if inner is not None and inner.type in self.lambdas:
                        lambdas.append(inner)
            elif part.type == "annotated_lambda":
                for inner in named(part):
                    if inner.type in self.lambdas:
                        args.append(inner)
                        lambdas.append(inner)
        if callee.type == "call_expression":
            # `server.addTool(name = "x") { request -> ... }`: the trailing lambda
            # is written as a call of the call. Only that one level is merged, so
            # `f(a)(b)(c)...` does not copy a growing argument list at each call.
            inner = named(callee)
            if any(p.type != "annotated_lambda" for p in parts[1:]) or (inner and inner[0].type == "call_expression"):
                return None
            inner_call = self.call(callee)
            if inner_call is None:
                return None
            return Call(inner_call.receiver, inner_call.name, inner_call.args + args, inner_call.new,
                        lambdas=inner_call.lambdas + lambdas)
        if callee.type == "navigation_expression":
            nav = named(callee)
            if len(nav) < 2 or nav[-1].type != "identifier":
                return None
            return Call(nav[0], self.text(nav[-1], 128), args, lambdas=lambdas)
        if callee.type == "identifier":
            name = self.text(callee, 128)
            return Call(None, name, args, name[:1].isupper(), lambdas=lambdas)
        return None

    def wrapped(self, node: Any) -> Any | None:
        kind = node.type
        if kind in ("parenthesized_expression", "interpolation"):
            inner = named(node)
            return inner[0] if inner else None
        if kind == "value_argument":
            inner = named(node)
            return inner[-1] if inner else None
        if kind == "as_expression":
            return node.child_by_field_name("left") or (named(node)[0] if named(node) else None)
        if kind == "unary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and op.type == "!!":
                return node.child_by_field_name("argument")
        return None

    def member(self, node: Any) -> tuple[Any, str] | None:
        if node.type != "navigation_expression":
            return None
        parts = named(node)
        if len(parts) < 2 or parts[-1].type != "identifier":
            return None
        return parts[0], self.text(parts[-1], 64)

    def index(self, node: Any) -> Any | None:
        if node.type != "index_expression":
            return None
        parts = named(node)
        return parts[0] if parts else None

    def string(self, node: Any) -> list[str | tuple[str, Any]] | None:
        if node.type not in ("string_literal", "multiline_string_literal"):
            return None
        out: list[str | tuple[str, Any]] = []
        buffer: list[str] = []

        def flush() -> None:
            # `$name` is not always read as an interpolation by the grammar, so
            # the literal text is searched for it.
            text = "".join(buffer)
            buffer.clear()
            last = 0
            for match in _KT_NAME_RE.finditer(text):
                out.append(text[last:match.start()])
                out.append(("name", match.group(1)))
                last = match.end()
            out.append(text[last:])

        for child in node.children:
            if child.type == "string_content":
                buffer.append(self.text(child, 512))
            elif child.type in ("escape_sequence", "character_escape_seq"):
                buffer.append("\x01")
            elif child.type == "interpolation":
                flush()
                inner = named(child)
                if inner:
                    out.append(("node", inner[0]))
        flush()
        return [part for part in out if part != ""]

    def binary(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "binary_expression":
            return None
        left, op, right = (node.child_by_field_name(f) for f in ("left", "operator", "right"))
        if left is None or op is None or right is None:
            return None
        return left, op.type, right

    def choice(self, node: Any) -> list[Any] | None:
        if node.type != "if_expression":
            return None
        cond = node.child_by_field_name("condition")
        return [c for c in named(node) if cond is None or c.id != cond.id]

    def collection(self, node: Any) -> list[Any] | None:
        return named(node) if node.type == "collection_literal" else None

    def _after(self, node: Any, token: str) -> Any | None:
        seen = False
        for child in node.children:
            if seen and child.is_named and "comment" not in child.type:
                return child
            if not child.is_named and child.type == token:
                seen = True
        return None

    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None:
        kind = node.type
        if kind == "property_declaration":
            target = next((c for c in named(node) if c.type in ("variable_declaration", "multi_variable_declaration")), None)
            return [(target, self._after(node, "="), False)] if target is not None else None
        if kind == "assignment":
            return [(node.child_by_field_name("left"), node.child_by_field_name("right"), False)]
        if kind == "for_statement":
            target = next((c for c in named(node) if c.type in ("variable_declaration", "multi_variable_declaration")), None)
            return [(target, self._after(node, "in"), True)] if target is not None else None
        return None

    def returned(self, node: Any) -> Any | None:
        if node.type != "return_expression":
            return None
        inner = named(node)
        return inner[0] if inner else None

    def expression_body(self, fn: Any) -> Any | None:
        if fn.type != "function_declaration":
            return None
        body = next((c for c in named(fn) if c.type == "function_body"), None)
        if body is None or not body.children or body.children[0].type != "=":
            return None
        inner = named(body)
        return inner[0] if inner else None

    def params(self, fn: Any) -> list[Param]:
        if fn.type in self.lambdas:
            found = next((c for c in named(fn) if c.type == "lambda_parameters"), None)
            if found is None:
                return [Param("it", "", ())]
            out = []
            for child in named(found):
                names = self.target_names(child)
                out.append(Param(names[0] if names else "", "", ()))
            return out
        params = next((c for c in named(fn) if c.type == "function_value_parameters"), None)
        if params is None:
            return []
        out = []
        pending: list[str] = []
        for child in named(params):
            if child.type == "parameter_modifiers":
                pending.extend(self.annotation_names(child))
            elif child.type == "parameter":
                parts = named(child)
                name = self.text(parts[0], 128) if parts and parts[0].type == "identifier" else ""
                kind = parts[1] if len(parts) > 1 else None
                out.append(Param(name, _simple_type(self.text(kind, 200)) if kind is not None else "", tuple(pending)))
                pending = []
        return out

    def annotation_names(self, modifiers: Any) -> list[str]:
        out = []
        for item in named(modifiers):
            if item.type == "annotation":
                out.append(self._annotation_name(item))
        return [name for name in out if name]

    def _annotation_name(self, annotation: Any) -> str:
        for child in named(annotation):
            if child.type == "constructor_invocation":
                kind = next((c for c in named(child) if c.type == "user_type"), None)
                return self.text(kind, 200) if kind is not None else ""
            if child.type == "user_type":
                return self.text(child, 200)
        return ""

    def annotations_of(self, fn: Any) -> list[tuple[str, Any]]:
        out = []
        for child in named(fn):
            if child.type == "modifiers":
                for item in named(child):
                    if item.type == "annotation":
                        out.append((self._annotation_name(item), item))
        return out

    def annotation_value(self, annotation: Any, key: str) -> str | None:
        for child in named(annotation):
            if child.type != "constructor_invocation":
                continue
            args = next((c for c in named(child) if c.type == "value_arguments"), None)
            for arg in named(args) if args is not None else []:
                parts = named(arg)
                if len(parts) == 2 and parts[0].type == "identifier" and self.text(parts[0], 32) == key:
                    return self.literal(parts[1], 80)
        return None

    def condition(self, node: Any) -> Any | None:
        return node.child_by_field_name("condition") if node.type == "if_expression" else None

    def target_names(self, target: Any) -> list[str]:
        if target is None:
            return []
        if target.type == "identifier":
            return [self.text(target, 128)]
        if target.type == "variable_declaration":
            parts = named(target)
            return [self.text(parts[0], 128)] if parts and parts[0].type == "identifier" else []
        if target.type == "multi_variable_declaration":
            return [name for child in named(target) for name in self.target_names(child)]
        return []

    def method_name(self, node: Any) -> str | None:
        if node.type != "function_declaration":
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def class_name(self, node: Any) -> str | None:
        if node.type not in ("class_declaration", "object_declaration"):
            return None
        name = node.child_by_field_name("name")
        return self.text(name, 128) if name is not None else None

    def imports(self, node: Any) -> list[tuple[str, str]] | None:
        if node.type != "import":
            return None
        path = next((c for c in named(node) if c.type == "qualified_identifier"), None)
        if path is None:
            return None
        dotted = self.text(path, 300).replace(" ", "")
        if any(c.type == "*" for c in node.children):
            return [("*", dotted)]
        alias = [c for c in named(node) if c.type == "identifier"]
        return [(self.text(alias[-1], 128) if alias else dotted.rsplit(".", 1)[-1], dotted)]

    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None:
        if node.type == "property_declaration":
            target = next((c for c in named(node) if c.type == "variable_declaration"), None)
            if target is None:
                return None
            parts = named(target)
            type_text = self.text(parts[1], 200) if len(parts) > 1 else ""
            names = self.target_names(target)
            return [(names[0], type_text, self._after(node, "="))] if names else None
        if node.type == "class_parameter":
            parts = named(node)
            name = next((p for p in parts if p.type == "identifier"), None)
            kind = next((p for p in parts if p.type in ("user_type", "nullable_type")), None)
            if name is None:
                return None
            return [(self.text(name, 128), self.text(kind, 200) if kind is not None else "", None)]
        return None


# -- the JVM sinks ----------------------------------------------------------------


class JvmFamily(Family):
    rule_of_bit = {
        SHELL: "AAK-TAINT-JVM-001",
        EVAL: "AAK-SPRING-AI-FILTER-EXPR-001",
        PATH: "AAK-TAINT-JVM-003",
        HTTP: "AAK-TAINT-JVM-004",
        SQL: "AAK-TAINT-JVM-005",
        DESER: "AAK-TAINT-JVM-006",
    }

    def kind(self, type_text: str, value_text: str) -> str | None:
        both = f"{type_text} {value_text}"
        if "Runtime.getRuntime()" in value_text or _simple_type(type_text) == "Runtime":
            return "runtime"
        for marker, kind in (
            ("FilterExpressionBuilder", "filter-builder"), ("FilterExpressionTextParser", "filter-parser"),
            ("ProcessBuilder", "processbuilder"), ("JdbcTemplate", "jdbc"), ("JdbcClient", "jdbc"),
            ("HttpClient", "httpclient"),
        ):
            if marker in both:
                return kind
        # A `File` or `Path`, declared as one or made by one of their factories:
        # a field or property holding the root a handler resolves names against.
        if _simple_type(type_text) in ("File", "Path") or _FILE_VALUE_RE.match(value_text):
            return "file"
        return None

    # -- entry points -------------------------------------------------------------

    def entries(self, file: File) -> None:
        syn = file.syntax
        assert isinstance(syn, (JavaSyntax, KotlinSyntax))
        spring = file.imports_from((f"{_SPRING_TOOL}.", _SPRING_TOOL))
        langchain = file.imports_from((f"{_LANGCHAIN_TOOL}.", _LANGCHAIN_TOOL))
        for fns in file.methods.values():
            for fn in fns:
                self._annotated(file, syn, fn, spring, langchain)
        sdk = file.imports_from(("io.modelcontextprotocol",))
        for node in file.calls:
            call = syn.call(node)
            if call is None or not call.lambdas:
                continue
            line = int(node.start_point[0]) + 1
            if call.new and call.name in ("SyncToolSpecification", "AsyncToolSpecification"):
                for index, arg in enumerate(call.args[:3]):
                    inner = syn.unwrap(arg)
                    if inner is not None and inner.id in {fn.id for fn in call.lambdas}:
                        rooted = index >= 2
                        self._lambda(file, inner, 1, rooted, "SyncToolSpecification" if "Sync" in call.name else "AsyncToolSpecification", None, line)
            elif call.name == "callHandler":
                self._lambda(file, call.lambdas[0], 1, True, "callHandler", None, line)
            elif call.name == "tool" and sdk and len(call.args) == 2 and isinstance(syn, JavaSyntax):
                self._lambda(file, call.lambdas[0], 1, False, "tool", None, line)
            elif call.name == "addTool" and isinstance(syn, KotlinSyntax) and file.imports_from(("io.modelcontextprotocol.kotlin",)):
                tool = self._named_literal(syn, call, "name")
                fn = call.lambdas[-1]
                params = syn.params(fn)
                seeds: list[tuple[tuple[str, ...], ...] | None] = [(("arguments",), ("params", "arguments"))] + [None] * (len(params) - 1)
                file.add(Entry(fn, seeds, EntryPoint("mcp-kotlin-sdk", "addTool", tool, line)))

    def _annotated(self, file: File, syn: Any, fn: Any, spring: bool, langchain: bool) -> None:
        for name, annotation in syn.annotations_of(fn):
            simple = name.rsplit(".", 1)[-1]
            if simple == "McpTool":
                framework, shape = "spring-ai-mcp", "@McpTool"
            elif simple == "Tool" and (name.startswith(_SPRING_TOOL) or (spring and not name.startswith(_LANGCHAIN_TOOL) and file.class_from("Tool", _SPRING_TOOL))):
                framework, shape = "spring-ai", "@Tool"
            elif simple == "Tool" and (name.startswith(_LANGCHAIN_TOOL) or (langchain and file.class_from("Tool", _LANGCHAIN_TOOL))):
                framework, shape = "langchain4j", "@Tool"
            else:
                continue
            seeds: list[tuple[tuple[str, ...], ...] | None] = []
            for param in syn.params(fn):
                if param.type in _INJECTED or set(param.annotations) & _INJECTED_ANNOTATIONS:
                    seeds.append(None)
                elif param.type == "CallToolRequest":
                    seeds.append((("arguments",),))
                else:
                    seeds.append(())
            tool = syn.annotation_value(annotation, "name") or syn.method_name(fn)
            file.add(Entry(fn, seeds, EntryPoint(framework, shape, tool, int(fn.start_point[0]) + 1)))
            return

    def _lambda(self, file: File, fn: Any, param: int, rooted: bool, shape: str, tool: str | None, line: int) -> None:
        params = file.syntax.params(fn)
        if param >= len(params):
            return
        seeds: list[tuple[tuple[str, ...], ...] | None] = [None] * len(params)
        seeds[param] = (("arguments",),) if rooted else ()
        file.add(Entry(fn, seeds, EntryPoint("mcp-java-sdk", shape, tool, line)))

    def _named_literal(self, syn: Any, call: Call, key: str) -> str | None:
        for arg in call.args:
            parts = named(arg) if arg.type == "value_argument" else []
            if len(parts) == 2 and parts[0].type == "identifier" and syn.text(parts[0], 32) == key:
                return syn.literal(parts[1], 80)
        return syn.literal(call.args[0], 80) if call.args else None

    # -- sinks, sanitizers and pass-throughs --------------------------------------

    def _class(self, unit: Unit, call: Call) -> str | None:
        """The class a static call names (`Files` in `Files.write`), through a
        static import for a bare call (`format(...)`)."""
        syn = unit.syntax
        if call.new:
            return call.name
        if call.receiver is None:
            target = unit.file.imports.get(call.name, "")
            parts = target.rsplit(".", 2)
            return parts[-2] if len(parts) == 3 and parts[-1] == call.name and parts[-2][:1].isupper() else None
        dotted = syn.dotted(call.receiver)
        if dotted is not None and dotted.rsplit(".", 1)[-1][:1].isupper():
            return dotted.rsplit(".", 1)[-1]
        return None

    def _receiver_kind(self, unit: Unit, call: Call, kind: str, ctor: str) -> bool:
        syn = unit.syntax
        receiver = syn.unwrap(call.receiver)
        if receiver is None:
            return False
        name = syn.ident(receiver)
        if name is not None:
            return unit.file.kinds.get(name) == kind
        inner = syn.call(receiver)
        if inner is None:
            return False
        if kind == "runtime":
            return inner.name == "getRuntime" and syn.dotted(inner.receiver) in ("Runtime", "java.lang.Runtime")
        return inner.new and inner.name == ctor

    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        cls = self._class(unit, call)
        name = call.name
        args = call.args
        file = unit.file
        # Sanitizers and values that carry nothing.
        if cls is not None and ((cls, name) in _CLEARS_STATIC or cls == "Math"):
            return True
        if not call.new and call.receiver is not None and name in _NON_CARRY:
            return True
        if not call.new and call.receiver is not None and name in _CLEARS_PATH and not args:
            unit.join(node, [(unit.v(call.receiver), ALL & ~PATH)])
            return True
        if cls == "FilenameUtils" and name == "getName":
            unit.pass_through(node, args[:1], ALL & ~PATH)
            return True
        # JVM-001: commands.
        if (name == "exec" and self._receiver_kind(unit, call, "runtime", "")) or (call.new and name == "ProcessBuilder"):
            self._command(unit, node, args, "Runtime.exec" if name == "exec" else "ProcessBuilder")
            return True
        if name == "command" and args and self._receiver_kind(unit, call, "processbuilder", "ProcessBuilder"):
            self._command(unit, node, args, "ProcessBuilder.command")
            return True
        if cls == "CommandLine" and name == "parse" and args:
            unit.add_sink(node, SHELL, "CommandLine.parse", args[:1])
            return True
        # JVM-003: files.
        if cls == "Files" and file.class_from("Files", "java.nio.file") and args:
            if name in _FILES_TWO:
                unit.add_sink(node, PATH, f"Files.{name}", args[:2])
                return True
            if name in _FILES_ONE:
                unit.add_sink(node, PATH, f"Files.{name}", args[:1])
                return True
        if call.new and name in _FILE_STREAMS and args:
            unit.add_sink(node, PATH, f"new {name}", args[:1])
            return True
        if not call.new and name in _FILE_METHODS and call.receiver is not None:
            # A sink only when the receiver turns out to be a `File` or `Path`.
            unit.add_sink(node, PATH, f"File.{name}", [call.receiver], need=FILE)
            return True
        # JVM-004: outbound requests.
        if not call.new and name in ("openConnection", "openStream") and call.receiver is not None:
            unit.add_sink(node, HTTP, f"URL.{name}", [call.receiver])
            return True
        if (cls == "HttpRequest" and name == "newBuilder" and args) or (not call.new and name == "uri" and call.receiver is not None and args):
            unit.add_sink(node, HTTP, "HttpRequest.newBuilder" if name == "newBuilder" else ".uri", args[:1])
            unit.from_receiver(node, call)
            return True
        if not call.new and name in _REST_TEMPLATE and args:
            unit.add_sink(node, HTTP, f"RestTemplate.{name}", args[:1])
            return True
        if (not call.new and name in _KTOR_VERBS and args and isinstance(unit.syntax, KotlinSyntax)
                and file.imports_from(("io.ktor.client",)) and self._receiver_kind(unit, call, "httpclient", "HttpClient")):
            unit.add_sink(node, HTTP, f"HttpClient.{name}", args[:1])
            return True
        # JVM-005: SQL built from the argument.
        if not call.new and args and (name in _SQL_METHODS or (
            name in _SQL_UPDATE and (self._receiver_kind(unit, call, "jdbc", "JdbcTemplate")
                                     or _SQL_RECEIVER_RE.search(unit.syntax.text(call.receiver, 64) if call.receiver is not None else ""))
        )) and call.receiver is not None and cls is None:
            unit.add_sink(node, SQL, f".{name}", args[:1], need=BUILT)
            unit.from_receiver(node, call)
            return True
        # JVM-006: deserialization and loading by name.
        if call.new and name == "ObjectInputStream" and args:
            unit.add_sink(node, DESER, "new ObjectInputStream", args[:1])
            return True
        if not call.new and args and (
            name in ("fromXML", "parseExpression", "loadClass")
            or (name == "eval" and call.receiver is not None)
            or (name == "readValue" and _default_typing(file))
        ):
            unit.add_sink(node, DESER, {"fromXML": "XStream.fromXML", "parseExpression": "SpEL parseExpression",
                                        "eval": "ScriptEngine.eval", "readValue": "ObjectMapper.readValue (default typing)"
                                        }.get(name, f".{name}"), args[:1])
            return True
        if (cls == "Class" and name == "forName" and args) or (call.new and name == "URLClassLoader" and args):
            unit.add_sink(node, DESER, "Class.forName" if name == "forName" else "new URLClassLoader", args[:1])
            return True
        # AAK-SPRING-AI-FILTER-EXPR-001: filter expressions.
        if not call.new and name == "filterExpression" and len(args) == 1:
            unit.add_sink(node, EVAL, "SearchRequest.filterExpression", args[:1])
            unit.from_receiver(node, call)
            return True
        if not call.new and name == "parse" and args and self._receiver_kind(unit, call, "filter-parser", "FilterExpressionTextParser"):
            unit.add_sink(node, EVAL, "FilterExpressionTextParser.parse", args[:1])
            return True
        if not call.new and name in _FILTER_KEYS and args and self._receiver_kind(unit, call, "filter-builder", "FilterExpressionBuilder"):
            unit.add_sink(node, EVAL, f"FilterExpressionBuilder.{name}", args[:1])
            return True
        return self._passes(unit, node, call, cls)

    def _passes(self, unit: Unit, node: Any, call: Call, cls: str | None) -> bool:
        name, args = call.name, call.args
        if (cls is not None and ((cls, name) in _FILE_SOURCES or (call.new and name == "File"))) or (
            call.receiver is None and name == "Path" and isinstance(unit.syntax, KotlinSyntax)
        ):
            vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
            if vertex is None:
                vertex = unit.graph.vertex()
                unit.set(node, vertex)
            unit.fileobj.add(vertex)
            return True
        if not call.new and call.receiver is not None and name in _FILE_CHAIN:
            unit.pass_through(node, [call.receiver, *args])
            return True
        if cls is not None and (cls, name) in _BUILT_STATIC or (not call.new and name == "formatted" and call.receiver is not None):
            self._format(unit, node, [call.receiver, *args] if name == "formatted" else args)
            return True
        if call.new and name in _BUILT_CONSTRUCTORS:
            vertex = unit.join(node, ((unit.v(arg), ALL) for arg in args), new=True)
            if vertex is None:
                vertex = unit.graph.vertex()
                unit.set(node, vertex)
            unit.built.add(vertex)
            return True
        if (cls is not None and (cls, name) in _PASSES_STATIC) or (call.new and name in _PASS_CONSTRUCTORS) or (
            call.receiver is None and name in _KOTLIN_PASSES
        ):
            unit.pass_through(node, args)
            return True
        if not call.new and call.receiver is not None and name in _MUTATORS:
            unit.mutate(node, call)
            return True
        if not call.new and call.receiver is not None and name in _ARG_CARRY:
            unit.pass_through(node, [call.receiver, *args])
            return True
        return False

    def _format(self, unit: Unit, node: Any, args: list[Any]) -> None:
        """`String.format(fmt, ...)`: the result is built from every argument;
        one placed after a fixed `scheme://host/` in the format only chooses the path."""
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
        """A command: its program when the program is not a literal, and the
        arguments after a shell's `-c` when it is a shell."""
        syn = unit.syntax
        elements = args
        if len(args) == 1:
            listed = self._elements(unit, args[0])
            if listed is None:
                unit.add_sink(node, SHELL, label, args[:1])
                return
            elements = listed
        if not elements:
            return
        program = syn.literal(elements[0])
        dangerous: list[Any] = []
        if program is None:
            dangerous.append(elements[0])
        elif program in _SHELLS:
            for index, element in enumerate(elements[1:], 1):
                if syn.literal(element) in _SHELL_FLAGS:
                    dangerous.extend(elements[index + 1:])
                    break
        unit.add_sink(node, SHELL, label, dangerous)

    def _elements(self, unit: Unit, arg: Any) -> list[Any] | None:
        """The items of an array or list written in place, or None."""
        syn = unit.syntax
        node = syn.unwrap(arg)
        if node is None:
            return None
        items = syn.collection(node)
        if items is not None:
            return items
        call = syn.call(node)
        if call is not None and call.name in _ELEMENT_CALLS:
            return call.args
        return None


def _default_typing(file: File) -> bool:
    found = getattr(file, "_default_typing", None)
    if found is None:
        found = b"enableDefaultTyping" in file.src or b"activateDefaultTyping" in file.src
        setattr(file, "_default_typing", found)
    return bool(found)


FAMILY = JvmFamily()
SYNTAX = {"java": JavaSyntax, "kotlin": KotlinSyntax}
