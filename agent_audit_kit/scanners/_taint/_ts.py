"""TypeScript and JavaScript adapter for the taint engine.

Sources are the parameters of a tool handler, recognised by how a framework
registers it:

  MCP TypeScript SDK   `<x>.registerTool(name, config, handler)` (when the config
                       declares an `inputSchema`), `<x>.tool(name, ..., handler)`
                       (when a schema sits before the handler), the low-level
                       `<x>.setRequestHandler(CallToolRequestSchema, handler)`,
                       or SDK 2.x's `<x>.setRequestHandler("tools/call", handler)`
                       (only `<request>.params.arguments` is a source), and
                       resource templates (`registerResource`, `resource`: the
                       handler's second parameter, the template's variables)
  FastMCP              `<x>.addTool({ execute })`
  Vercel AI SDK        `tool({ execute })`, `tool` imported from `ai`
  OpenAI Agents JS     `tool({ execute })`, `tool` imported from `@openai/agents`
  Mastra               `createTool({ execute })` from `@mastra/core`: the whole
                       first parameter (v1 `inputData`, pre-v1 `{ context }`)
  LangChain.js         `tool(fn, ...)` from `@langchain/core/tools`,
                       `new DynamicStructuredTool({ func })`, `new DynamicTool(...)`
  Genkit               `<ai>.defineTool(config, fn)`
  any other import     `createTool({ execute })`, `defineTool(config, fn)`

A handler written inline, or named as a function or `this.<method>` the file
defines, is read with everything written inside it, closures included. Sinks
are resolved through the file's imports (`import`, `require`, `await import`,
TypeScript's `import x = require`, `node:` prefixes, a name destructured from a
module or assigned from one, `promisify(...)` of one): child_process and execa
commands and `Bun.spawn`, `eval`, `Function`, `vm` and string timers, `fs` and
`fs-extra` paths, `fetch`, axios, http(s), got, undici and ky URLs, and SQL
built by interpolation or concatenation for `.query`, `.execute` and `.raw`,
or passed to Prisma's and postgres.js's unsafe raw calls.

One hop: a call to a function or method the same file defines, with a tainted
argument, reads that function once per parameter (the first
`MAX_HELPER_PARAMS`) and reports the sinks the parameter reaches there; a
function whose return is built from the parameter taints what it returns.
Calls inside that function are not followed.

Grammar API: only `Parser`, `Language` and `Node.type`, `children`,
`child_by_field_name`, `start_byte`, `end_byte`, `start_point`, `id` and
`descendant_count`, which py-tree-sitter 0.23 to 0.25 all have. The Query API
changed between those releases and is not used.
"""

from __future__ import annotations

import functools
import heapq
import re
from typing import Any, Iterable

from ._core import (
    ALL,
    EVAL,
    HTTP,
    MAX_ENTRY_POINTS,
    MAX_HELPER_PARAMS,
    MAX_NODES,
    MAX_VIA,
    PATH,
    RULE_OF_BIT,
    SHELL,
    SQL,
    EntryPoint,
    Flow,
    Graph,
    TooManyNodes,
)

GRAMMAR_PACKAGE = "tree-sitter-typescript"
# TypeScript proper takes `<T>x` casts, which JSX forbids; every other suffix is
# read with the TSX grammar, a superset of JavaScript with JSX.
TS_SUFFIXES = (".ts", ".mts", ".cts")

# A file is parsed only when it holds one of these: the cheap necessary
# condition for a registration the engine recognises.
MARKER_RE = re.compile(
    r"\b(?:registerTool|tool|addTool|createTool|defineTool|registerResource|resource)\s*\("
    r"|\bCallToolRequestSchema\b|\bDynamic(?:Structured)?Tool\b"
    r"|\bsetRequestHandler\s*\(\s*[`'\"]tools/call[`'\"]"
)

_FUNCTIONS = frozenset({
    "arrow_function", "function_expression", "function", "function_declaration",
    "generator_function", "generator_function_declaration", "method_definition",
})
_FUNCTION_VALUES = frozenset({"arrow_function", "function_expression", "function", "generator_function"})
# Wrappers whose value is their one operand.
_UNWRAP = frozenset({
    "parenthesized_expression", "await_expression", "as_expression", "satisfies_expression",
    "non_null_expression", "type_assertion",
})
_SKIP_IN_PATTERN = frozenset({"type_annotation", "property_identifier"})
_BINDING_KINDS = frozenset({
    "assignment_expression", "augmented_assignment_expression", "variable_declarator", "for_in_statement",
})

# Binary operators whose result holds an operand's text.
_CARRY_OPERATORS = frozenset({"+", "||", "&&", "??"})
# Methods on a tainted value whose result is a boolean or a number.
_NON_CARRY_METHODS = frozenset({
    "startsWith", "endsWith", "includes", "test", "has", "indexOf", "lastIndexOf",
    "localeCompare", "every", "some", "findIndex", "findLastIndex", "hasOwnProperty",
    "isArray", "isInteger", "isFinite", "isNaN",
})
# Schema validators: what they return is what they were given.
_PARSE_METHODS = frozenset({"parse", "safeParse", "parseAsync", "safeParseAsync", "validate", "validateSync", "cast"})
# Array and promise methods whose callback's first parameter takes the receiver's items.
_CALLBACK_METHODS = frozenset({
    "map", "forEach", "filter", "flatMap", "find", "findLast", "some", "every", "then", "sort",
})

# A URL whose host is fixed before this point: a literal `scheme://host` then a
# path, query or fragment, or a leading value (a base URL) then one. A
# substitution is written as \x00.
_FIXED_HOST_RE = re.compile(r"(?:[^/\x00]*://[^/?#\x00]+|\x00[^/?#:]*)[/?#]")
_DESC_CAP = 256

# (module, export) -> (bit, argument rule, label). Module "" is a global.
_FS_ONE_PATH = (
    "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
    "open", "openSync", "createReadStream", "createWriteStream", "unlink", "unlinkSync",
    "rm", "rmSync", "rmdir", "rmdirSync", "mkdir", "mkdirSync", "truncate", "truncateSync",
    "outputFile", "outputFileSync", "readJson", "readJsonSync", "writeJson", "writeJsonSync",
    "outputJson", "outputJsonSync", "remove", "removeSync",
)
_FS_TWO_PATHS = (
    "rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "symlink", "symlinkSync",
    "link", "linkSync", "copy", "copySync", "move", "moveSync",
)
_HTTP_VERBS = ("get", "post", "put", "delete", "patch", "head", "options", "request", "stream")
_SINKS: dict[tuple[str, str], tuple[int, str, str]] = {
    ("child_process", "exec"): (SHELL, "arg0", "child_process.exec"),
    ("child_process", "execSync"): (SHELL, "arg0", "child_process.execSync"),
    ("child_process", "spawn"): (SHELL, "proc", "child_process.spawn"),
    ("child_process", "spawnSync"): (SHELL, "proc", "child_process.spawnSync"),
    ("child_process", "execFile"): (SHELL, "proc", "child_process.execFile"),
    ("child_process", "execFileSync"): (SHELL, "proc", "child_process.execFileSync"),
    ("execa", ""): (SHELL, "proc", "execa"),
    ("execa", "execa"): (SHELL, "proc", "execa"),
    ("execa", "execaSync"): (SHELL, "proc", "execaSync"),
    ("execa", "sync"): (SHELL, "proc", "execa.sync"),
    ("execa", "execaCommand"): (SHELL, "arg0", "execaCommand"),
    ("execa", "execaCommandSync"): (SHELL, "arg0", "execaCommandSync"),
    ("execa", "command"): (SHELL, "arg0", "execa.command"),
    ("execa", "commandSync"): (SHELL, "arg0", "execa.commandSync"),
    ("shelljs", "exec"): (SHELL, "arg0", "shelljs.exec"),
    ("", "Bun.spawn"): (SHELL, "bun", "Bun.spawn"),
    ("", "Bun.spawnSync"): (SHELL, "bun", "Bun.spawnSync"),
    ("", "eval"): (EVAL, "arg0", "eval"),
    ("", "Function"): (EVAL, "any", "Function"),
    ("", "setTimeout"): (EVAL, "arg0", "setTimeout"),
    ("", "setInterval"): (EVAL, "arg0", "setInterval"),
    ("vm", "runInNewContext"): (EVAL, "arg0", "vm.runInNewContext"),
    ("vm", "runInThisContext"): (EVAL, "arg0", "vm.runInThisContext"),
    ("vm", "runInContext"): (EVAL, "arg0", "vm.runInContext"),
    ("vm", "compileFunction"): (EVAL, "arg0", "vm.compileFunction"),
    ("vm", "Script"): (EVAL, "arg0", "vm.Script"),
    ("", "fetch"): (HTTP, "url", "fetch"),
    ("node-fetch", ""): (HTTP, "url", "node-fetch"),
    ("undici", "fetch"): (HTTP, "url", "undici.fetch"),
    ("undici", "request"): (HTTP, "url", "undici.request"),
    **{("fs", name): (PATH, "arg0", f"fs.{name}") for name in _FS_ONE_PATH},
    **{("fs", name): (PATH, "args01", f"fs.{name}") for name in _FS_TWO_PATHS},
    **{(mod, ""): (HTTP, "url", mod) for mod in ("axios", "got", "ky")},
    **{(mod, verb): (HTTP, "url", f"{mod}.{verb}") for mod in ("axios", "got", "ky") for verb in _HTTP_VERBS},
    **{(mod, verb): (HTTP, "url", f"{mod}.{verb}") for mod in ("http", "https") for verb in ("get", "request")},
}
# Sinks known by their method name alone, on any receiver.
_METHOD_SINKS: dict[str, tuple[int, str]] = {
    "query": (SQL, "sqlbuilt"),
    "execute": (SQL, "sqlbuilt"),
    "raw": (SQL, "sqlbuilt"),
    "$queryRawUnsafe": (SQL, "arg0"),
    "$executeRawUnsafe": (SQL, "arg0"),
}
_CLEARS: dict[tuple[str, str], int] = {
    ("", "Number"): ALL,
    ("", "parseInt"): ALL,
    ("", "parseFloat"): ALL,
    ("", "Boolean"): ALL,
    ("", "Number.parseInt"): ALL,
    ("", "Number.parseFloat"): ALL,
    ("path", "basename"): PATH,
    ("shell-quote", "quote"): SHELL,
}
_PASSES = frozenset({
    ("", "String"), ("", "JSON.parse"), ("", "JSON.stringify"), ("", "decodeURIComponent"),
    ("", "decodeURI"), ("", "encodeURI"), ("", "encodeURIComponent"), ("", "Buffer.from"),
    ("", "Array.from"), ("", "Object.values"), ("", "Object.entries"), ("", "Object.keys"),
    ("", "Object.assign"), ("", "structuredClone"), ("", "URL"), ("url", "URL"),
    ("url", "pathToFileURL"), ("url", "fileURLToPath"), ("path", "join"), ("path", "resolve"),
    ("path", "normalize"), ("path", "relative"), ("path", "dirname"), ("path", "format"),
    ("util", "format"),
})
# A containment check: `x.startsWith(root)`, or a call whose name says it checks one.
_CONTAINMENT_NAME_RE = re.compile(r"(?i)within|inside|allowed|contain|subpath|issafe|safepath")
# A shell a process call names as its program, by its file name (`/bin/bash` and
# `bash.exe` too), and the options that hand it a command. A POSIX shell runs the
# first operand after a `-c`, alone or in a cluster (`-lc`, `-euc`), and hands the
# operands after that to it as `$0`, `$1` and on, which it does not parse;
# cmd.exe after `/c` or `/k`, and PowerShell after `-Command` or
# `-EncodedCommand`, run every argument that follows as the command.
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_POSIX_SCRIPT_FLAG_RE = re.compile(r"-[A-Za-z]*c[A-Za-z]*\Z")
# The POSIX shell options that take the next argument as their value.
_POSIX_VALUE_OPTIONS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_CMD_SHELLS = frozenset({"cmd"})
_CMD_COMMAND_FLAGS = frozenset({"/c", "/k"})
_POWERSHELLS = frozenset({"powershell", "pwsh"})
_POWERSHELL_COMMAND_FLAGS = frozenset({"-command", "-c", "-encodedcommand", "-e", "-ec"})
# PowerShell runs a script file after `-File`, and every argument after it is
# that script's own.
_POWERSHELL_FILE_FLAGS = frozenset({"-file", "-f"})
_SHELL_FLAG_CAP = 64

_FRAMEWORK_NAMES = {
    "mcp-sdk": "MCP TypeScript SDK",
    "fastmcp": "FastMCP",
    "vercel-ai": "Vercel AI SDK",
    "openai-agents": "OpenAI Agents JS",
    "mastra": "Mastra",
    "langchain": "LangChain.js",
    "genkit": "Genkit",
    "generic": "tool factory",
}


def framework_name(framework: str) -> str:
    return _FRAMEWORK_NAMES.get(framework, framework)


def load_parser(dialect: str) -> Any | None:
    """Build a parser for "typescript" or "tsx", or None when the grammar is
    absent or this py-tree-sitter cannot load it. Uncached: `parser` caches it,
    and `_ts_stdio_taint._load` keeps a cache of its own."""
    try:
        import tree_sitter_typescript as ts_ts
        from tree_sitter import Language, Parser
    except Exception:
        return None
    try:
        capsule = ts_ts.language_tsx() if dialect == "tsx" else ts_ts.language_typescript()
        return Parser(Language(capsule))
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def parser(dialect: str) -> Any | None:
    """The parser for "typescript" or "tsx", built once, or None."""
    return load_parser(dialect)


def available() -> bool:
    return parser("typescript") is not None and parser("tsx") is not None


def grammar_version() -> str:
    try:
        from importlib.metadata import version

        return f"{GRAMMAR_PACKAGE} {version(GRAMMAR_PACKAGE)}"
    except Exception:
        return ""


def has_marker(text: str) -> bool:
    return MARKER_RE.search(text) is not None


def dialect_for(path: str) -> str:
    return "typescript" if path.lower().endswith(TS_SUFFIXES) else "tsx"


def _unwrap(node: Any) -> Any:
    while node is not None and node.type in _UNWRAP:
        named = _named(node)
        # `<T>x` writes the type first; every other wrapper writes its operand first.
        node = (named[-1] if node.type == "type_assertion" else named[0]) if named else None
    return node


def _named(node: Any) -> list[Any]:
    return [child for child in node.children if child.is_named and child.type != "comment"]


def _args(call: Any) -> list[Any]:
    args = call.child_by_field_name("arguments")
    if args is None or args.type != "arguments":
        return []
    return _named(args)


def _params(fn: Any) -> list[Any]:
    """The pattern of each parameter of `fn`, in order (`this` left out)."""
    single = fn.child_by_field_name("parameter")
    if single is not None:
        return [single]
    params = fn.child_by_field_name("parameters")
    if params is None:
        return []
    out = []
    for child in _named(params):
        pattern = child.child_by_field_name("pattern") if child.type in ("required_parameter", "optional_parameter") else child
        if pattern is not None and pattern.type != "this":
            out.append(pattern)
    return out


class _File:
    """One parsed file: its imports, functions and tool handlers, and the graphs
    built for them."""

    def __init__(self, src: bytes, root: Any) -> None:
        self.src = src
        count = getattr(root, "descendant_count", None)
        if count is not None and count > MAX_NODES:
            raise TooManyNodes(f"TypeScript syntax tree of {count:,} nodes, over the data-flow check's {MAX_NODES:,}")
        self.imports: dict[str, tuple[str, str]] = {}
        self.functions: dict[str, list[Any]] = {}
        self.methods: dict[str, list[Any]] = {}
        self.entries: list[tuple[Any, int, tuple[str, ...] | None, EntryPoint]] = []
        self.registrations = 0
        self._graphs: dict[tuple[int, bool, bool], _Unit] = {}
        self._summaries: dict[tuple[int, int], tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]] = {}
        self._named_summaries: dict[tuple[str, int], tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]] = {}
        calls: list[Any] = []
        seen = 0
        stack = [root]
        while stack:
            node = stack.pop()
            seen += 1
            kind = node.type
            if kind == "import_statement":
                self._import(node)
            elif kind == "variable_declarator":
                self._declarator(node)
            elif kind in ("function_declaration", "generator_function_declaration"):
                name = node.child_by_field_name("name")
                if name is not None:
                    self.functions.setdefault(self.text(name), []).append(node)
            elif kind == "method_definition":
                name = node.child_by_field_name("name")
                if name is not None:
                    self.methods.setdefault(self.text(name), []).append(node)
            elif kind in ("call_expression", "new_expression"):
                calls.append(node)
            # Punctuation and keywords are leaves nothing here reads.
            stack.extend(child for child in reversed(node.children) if child.is_named)
        if count is None and seen > MAX_NODES:
            raise TooManyNodes(f"TypeScript syntax tree of {seen:,} nodes, over the data-flow check's {MAX_NODES:,}")
        # What building every graph may read, in named nodes: each handler once,
        # each helper once more, with room to spare. Only functions nested in
        # functions that are each analysed on their own come near it.
        self.budget = 4 * seen + 50_000
        for call in calls:
            if self.registrations >= MAX_ENTRY_POINTS:
                break
            self._entry(call)

    # -- reading ---------------------------------------------------------------

    def text(self, node: Any, cap: int | None = None) -> str:
        end = node.end_byte if cap is None else min(node.end_byte, node.start_byte + cap)
        return self.src[node.start_byte:end].decode("utf-8", errors="replace")

    def string_value(self, node: Any, cap: int = 512) -> str | None:
        """The text of a string literal, or of a template literal with no
        substitution; None for anything else."""
        node = _unwrap(node)
        if node is None or node.type not in ("string", "template_string"):
            return None
        parts = []
        for child in node.children:
            if child.type == "template_substitution":
                return None
            if child.type in ("string_fragment", "escape_sequence"):
                parts.append(self.text(child, cap))
        return "".join(parts)[:cap]

    def module_of(self, call: Any) -> str | None:
        """`m` for `require("m")` and `import("m")`."""
        call = _unwrap(call)
        if call is None or call.type != "call_expression":
            return None
        fn = call.child_by_field_name("function")
        if fn is None or not (fn.type == "import" or (fn.type == "identifier" and self.text(fn) == "require")):
            return None
        args = _args(call)
        return self.string_value(args[0]) if len(args) == 1 else None

    def canonical(self, node: Any) -> tuple[str, str] | None:
        """(module, dotted export) a callee names through the file's imports;
        module "" for a global."""
        parts: list[str] = []
        current = _unwrap(node)
        for _ in range(8):
            if current is None:
                return None
            kind = current.type
            if kind == "member_expression":
                prop = current.child_by_field_name("property")
                if prop is None:
                    return None
                parts.append(self.text(prop, 64))
                current = _unwrap(current.child_by_field_name("object"))
                continue
            if kind == "identifier":
                name = self.text(current, 128)
                module, member = self.imports.get(name, ("", name))
            elif kind == "call_expression":
                found = self.module_of(current)
                if found is None:
                    return None
                module, member = found, ""
            else:
                return None
            parts.reverse()
            return _normal(module, ".".join(part for part in (member, *parts) if part))
        return None

    # -- the walk ---------------------------------------------------------------

    def _import(self, node: Any) -> None:
        source = node.child_by_field_name("source")
        clause = None
        for child in _named(node):
            if child.type in ("import_clause", "import_require_clause"):
                clause = child
        if clause is not None and clause.type == "import_require_clause":
            source = clause.child_by_field_name("source")
        module = self.string_value(source) if source is not None else None
        if module is None or clause is None:
            return
        for child in _named(clause):
            if child.type == "identifier":
                self.imports.setdefault(self.text(child), (module, ""))
            elif child.type == "namespace_import":
                for name in _named(child):
                    self.imports.setdefault(self.text(name), (module, ""))
            elif child.type == "named_imports":
                for spec in _named(child):
                    if spec.type != "import_specifier":
                        continue
                    name = spec.child_by_field_name("name")
                    alias = spec.child_by_field_name("alias") or name
                    if name is None or alias is None:
                        continue
                    exported = self.string_value(name) or self.text(name, 128)
                    self.imports.setdefault(self.text(alias, 128), (module, "" if exported == "default" else exported))

    def _declarator(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if name is None or value is None:
            return
        if value.type in _FUNCTION_VALUES and name.type == "identifier":
            self.functions.setdefault(self.text(name), []).append(value)
            return
        bound = self._bound_value(value)
        if bound is None:
            return
        module, member = bound
        if name.type == "identifier":
            self.imports.setdefault(self.text(name, 128), (module, member))
        elif name.type == "object_pattern":
            for item in _named(name):
                if item.type == "object_assignment_pattern":
                    # `{ exec = fallback }`: the module's export when it has one.
                    item = item.child_by_field_name("left") or item
                if item.type == "shorthand_property_identifier_pattern":
                    key = alias = self.text(item, 128)
                elif item.type == "pair_pattern":
                    key_node, alias_node = item.child_by_field_name("key"), item.child_by_field_name("value")
                    if key_node is None or alias_node is None or alias_node.type != "identifier":
                        continue
                    key, alias = self.text(key_node, 128).strip("\"'"), self.text(alias_node, 128)
                else:
                    continue
                if key == "default":
                    self.imports.setdefault(alias, (module, member))
                else:
                    self.imports.setdefault(alias, _normal(module, f"{member}.{key}" if member else key))

    def _bound_value(self, value: Any) -> tuple[str, str] | None:
        """What a declaration binds when it names a module or one of its exports:
        `require(...)`, `await import(...)`, a member of either, a name already
        bound, or `promisify(...)` of any of these."""
        module = self.module_of(value)
        if module is not None:
            return _normal(module, "")
        if value.type == "call_expression":
            fn = value.child_by_field_name("function")
            args = _args(value)
            if fn is not None and len(args) == 1 and self.canonical(fn) == ("util", "promisify"):
                return self.canonical(args[0])
            return None
        if value.type in ("member_expression", "identifier"):
            found = self.canonical(value)
            if found is not None and found[0]:
                return found
        return None

    def _handler(self, node: Any | None) -> list[Any]:
        """The function a registration names: inline, a function or method the
        file defines, or `<it>.bind(...)` of one (a few deep: a crafted chain of
        `.bind` calls is not unwound)."""
        node = _unwrap(node)
        for _ in range(4):
            if node is None or node.type != "call_expression":
                break
            fn = node.child_by_field_name("function")
            prop = fn.child_by_field_name("property") if fn is not None and fn.type == "member_expression" else None
            if prop is None or self.text(prop, 16) != "bind":
                return []
            node = _unwrap(fn.child_by_field_name("object"))
        if node is None:
            return []
        if node.type in _FUNCTION_VALUES or node.type == "method_definition":
            return [node]
        if node.type in ("identifier", "shorthand_property_identifier"):
            return list(self.functions.get(self.text(node, 128), ()))
        if node.type == "member_expression":
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            if obj is not None and prop is not None and obj.type == "this":
                return list(self.methods.get(self.text(prop, 128), ()))
        return []

    def _property(self, obj: Any | None, key: str) -> Any | None:
        """The function an object literal gives `key`."""
        obj = _unwrap(obj)
        if obj is None or obj.type != "object":
            return None
        for item in _named(obj):
            if item.type == "pair":
                name = item.child_by_field_name("key")
                if name is not None and self.text(name, 64).strip("\"'") == key:
                    return item.child_by_field_name("value")
            elif item.type == "method_definition":
                name = item.child_by_field_name("name")
                if name is not None and self.text(name, 64) == key:
                    return item
            elif item.type == "shorthand_property_identifier" and self.text(item, 64) == key:
                return item
        return None

    def _has_key(self, obj: Any, key: str) -> bool:
        return self._property(obj, key) is not None or any(
            item.type == "spread_element" for item in _named(obj)
        )

    def _entry(self, call: Any) -> None:
        args = _args(call)
        line = int(call.start_point[0]) + 1
        fn = call.child_by_field_name("constructor" if call.type == "new_expression" else "function")
        if fn is None or not args:
            return
        if call.type == "new_expression":
            name = self.text(fn, 64).rsplit(".", 1)[-1]
            if name in ("DynamicStructuredTool", "DynamicTool"):
                self._add(self._property(args[0], "func"), 0, None, "langchain", name, self._tool_name(args[0]), line)
            return
        if fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            method = self.text(prop, 64) if prop is not None else ""
            self._member_entry(method, args, line)
            return
        resolved = self.canonical(fn)
        if resolved is None:
            return
        module, member = resolved
        if member == "tool" and module in ("ai", "@openai/agents", "@openai/agents-core"):
            framework = "vercel-ai" if module == "ai" else "openai-agents"
            self._add(self._property(args[0], "execute"), 0, None, framework, "tool", self._tool_name(args[0]), line)
        elif member == "tool" and module == "@langchain/core/tools":
            self._add(args[0], 0, None, "langchain", "tool", self._tool_name(args[-1]), line)
        elif member == "createTool":
            framework = "mastra" if module.startswith("@mastra/core") else "generic"
            self._add(self._property(args[0], "execute"), 0, None, framework, "createTool", self._tool_name(args[0], "id"), line)
        elif member == "defineTool":
            handler = args[-1] if len(args) > 1 else self._property(args[0], "execute")
            self._add(handler, 0, None, "generic", "defineTool", self._tool_name(args[0]), line)

    def _member_entry(self, method: str, args: list[Any], line: int) -> None:
        name = self.string_value(args[0], 80)
        if method == "registerTool" and len(args) >= 3:
            config = _unwrap(args[1])
            if config is not None and config.type == "object" and not self._has_key(config, "inputSchema"):
                return
            self._add(args[-1], 0, None, "mcp-sdk", "registerTool", name, line)
        elif method == "tool" and len(args) >= 2:
            # `server.tool(name, [description], [schema], [annotations], handler)`:
            # without a schema the handler's only parameter is the request context.
            if any(self.string_value(arg) is None for arg in args[1:-1]):
                self._add(args[-1], 0, None, "mcp-sdk", "tool", name, line)
        elif method == "setRequestHandler" and len(args) == 2:
            # 1.x names the request by its schema, 2.x by its method:
            # `setRequestHandler("tools/call", handler)`.
            if (
                self.text(args[0], 128).rsplit(".", 1)[-1] == "CallToolRequestSchema"
                or self.string_value(args[0], 64) == "tools/call"
            ):
                self._add(args[1], 0, ("params", "arguments"), "mcp-sdk", "setRequestHandler", None, line)
        elif method in ("registerResource", "resource") and len(args) >= 3:
            if self.string_value(args[1]) is None:
                self._add(args[-1], 1, None, "mcp-sdk", method, name, line)
        elif method == "addTool":
            self._add(self._property(args[0], "execute"), 0, None, "fastmcp", "addTool", self._tool_name(args[0]), line)
        elif method == "defineTool" and len(args) >= 2:
            self._add(args[-1], 0, None, "genkit", "defineTool", self._tool_name(args[0]), line)

    def _tool_name(self, obj: Any | None, key: str = "name") -> str | None:
        value = self._property(obj, key) if obj is not None else None
        return self.string_value(value, 80) if value is not None else None

    def _add(
        self, handler: Any | None, param: int, root: tuple[str, ...] | None,
        framework: str, shape: str, tool: str | None, line: int,
    ) -> None:
        if self.registrations >= MAX_ENTRY_POINTS:
            return
        self.registrations += 1
        for fn in self._handler(handler):
            self.entries.append((fn, param, root, EntryPoint(framework, shape, tool, line)))

    # -- analysis ---------------------------------------------------------------

    def unit(self, fn: Any, rooted: bool, follow: bool) -> _Unit:
        """The graph of `fn`. A handler's graph follows calls to the file's
        functions one hop (`follow`); a helper's graph follows none."""
        key = (fn.id, rooted, follow)
        found = self._graphs.get(key)
        if found is None:
            found = self._graphs[key] = _Unit(self, fn, rooted, follow)
        return found

    def spend(self, nodes: int) -> None:
        self.budget -= nodes
        if self.budget < 0:
            raise TooManyNodes("TypeScript functions nested too deeply for the data-flow check to read each once")

    def summary(self, fn: Any, index: int) -> tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]:
        """What parameter `index` of `fn` reaches: the bits its returns carry, and
        (bit, sink label, line, names) for each sink it reaches."""
        key = (fn.id, index)
        found = self._summaries.get(key)
        if found is not None:
            return found
        unit = self.unit(fn, False, False)
        params = _params(fn)
        seeds: dict[int, int] = {}
        if index < len(params):
            for name in unit.bound_names(params[index]):
                seeds[unit.graph.name(name)] = ALL
        mask, pred = unit.graph.propagate(seeds)
        returned = 0
        for vertex, keep in unit.returns.get(fn.id, ()):
            returned |= mask[vertex] & keep
        reached = []
        for sink in unit.sinks:
            bits, vertex = sink.reached(mask, unit)
            if bits:
                reached.append((bits, sink.label, sink.line, unit.graph.via(pred, vertex)))
        result = (returned, reached)
        self._summaries[key] = result
        return result

    def summary_of(self, name: str, targets: list[Any], index: int) -> tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]:
        """`summary` over every function the file defines under `name`, once per
        name and parameter, so a call costs one lookup however many there are."""
        key = (name, index)
        found = self._named_summaries.get(key)
        if found is None:
            returned = 0
            reached: list[tuple[int, str, int, tuple[str, ...]]] = []
            for target in targets:
                bits, sinks = self.summary(target, index)
                returned |= bits
                reached.extend(sinks)
            found = self._named_summaries[key] = (returned, reached)
        return found

    def flows(self) -> list[Flow]:
        # One use per handler, parameter and root: two registrations naming one
        # function seed it once. Handlers inside another handler are read with
        # it, their parameters seeded in the outer one's graph, so each node is
        # read once.
        unique: dict[int, tuple[Any, dict[tuple[int, tuple[str, ...] | None], EntryPoint]]] = {}
        for fn, param, root, entry in self.entries:
            unique.setdefault(fn.id, (fn, {}))[1].setdefault((param, root), entry)
        ordered = sorted(unique.values(), key=lambda item: (item[0].start_byte, -item[0].end_byte))
        groups: list[tuple[Any, list[tuple[Any, int, tuple[str, ...] | None, EntryPoint]]]] = []
        for fn, uses in ordered:
            members = [(fn, param, root, entry) for (param, root), entry in uses.items()]
            if groups and fn.end_byte <= groups[-1][0].end_byte:
                groups[-1][1].extend(members)
            else:
                groups.append((fn, members))
        out: list[Flow] = []
        # Per helper and parameter, the bits already reported: a helper called
        # from every handler reports its sinks once, not once per call.
        reported: dict[tuple[str, int], int] = {}
        for fn, members in groups:
            out.extend(self._group_flows(fn, members, reported))
        return out

    def _group_flows(
        self,
        fn: Any,
        members: list[tuple[Any, int, tuple[str, ...] | None, EntryPoint]],
        reported: dict[tuple[str, int], int],
    ) -> list[Flow]:
        rooted = any(root is not None for _f, _p, root, _e in members)
        unit = self.unit(fn, rooted, True)
        seeds: dict[int, int] = {}
        for handler, param, root, _entry in members:
            params = _params(handler)
            if param >= len(params):
                continue
            if root is None:
                for name in unit.bound_names(params[param]):
                    seeds[unit.graph.name(name)] = ALL
        for vertex in unit.root_sources:
            seeds[vertex] = ALL
        mask, pred = unit.graph.propagate(seeds)
        entry_at = _innermost(members, [sink.offset for sink in unit.sinks] + [call.offset for call in unit.hops])

        out = []
        for sink in unit.sinks:
            bits, vertex = sink.reached(mask, unit)
            if bits:
                out.append(Flow(RULE_OF_BIT[bits], sink.line, entry_at[sink.offset], sink.label,
                                unit.graph.via(pred, vertex), None))
        for call in unit.hops:
            for index, arg in enumerate(call.args[:MAX_HELPER_PARAMS]):
                if arg is None:
                    continue
                done = reported.get((call.name, index), 0)
                new = mask[arg] & ~done
                if not new:
                    continue
                reported[(call.name, index)] = done | new
                before = unit.graph.via(pred, arg)
                _returned, reached = self.summary_of(call.name, call.targets, index)
                for bit, label, line, after in reached:
                    if bit & new:
                        via = tuple(dict.fromkeys(before + after))[:MAX_VIA]
                        out.append(Flow(RULE_OF_BIT[bit], line, entry_at[call.offset], label, via, call.name))
        return out


def _innermost(
    members: list[tuple[Any, int, tuple[str, ...] | None, EntryPoint]], offsets: list[int],
) -> dict[int, EntryPoint]:
    """The innermost handler of a group holding each offset, in one sweep: the
    handlers of a group nest, so the open ones form a stack."""
    spans = sorted(
        (member[0].start_byte, -member[0].end_byte, -index) for index, member in enumerate(members)
    )
    found: dict[int, EntryPoint] = {}
    stack: list[tuple[int, EntryPoint]] = []
    position = 0
    for offset in sorted(set(offsets)):
        while position < len(spans) and spans[position][0] <= offset:
            start, negative_end, negative_index = spans[position]
            while stack and stack[-1][0] <= start:
                stack.pop()
            stack.append((-negative_end, members[-negative_index][3]))
            position += 1
        while stack and stack[-1][0] <= offset:
            stack.pop()
        found[offset] = stack[-1][1] if stack else members[0][3]
    return found


def _normal(module: str, member: str) -> tuple[str, str]:
    if module.startswith("node:"):
        module = module[5:]
    if module in ("fs/promises", "fs-extra", "graceful-fs"):
        module = "fs"
    if member.startswith("default."):
        member = member[8:]
    elif member == "default":
        member = ""
    if module == "fs" and member.startswith("promises."):
        member = member[9:]
    if module == "path" and member.startswith(("posix.", "win32.")):
        member = member.split(".", 1)[1]
    if module == "" and member.startswith("globalThis."):
        member = member[11:]
    return module, member


class _Sink:
    __slots__ = ("bit", "label", "line", "offset", "args", "built")

    def __init__(self, bit: int, label: str, line: int, offset: int, args: list[tuple[int, int]], built: bool) -> None:
        self.bit = bit
        self.label = label
        self.line = line
        self.offset = offset
        # (vertex, bits it may carry here): the path bit is dropped for a value a
        # containment check guards.
        self.args = args
        # SQL through `.query`, `.execute` and `.raw` counts only a built string.
        self.built = built

    def reached(self, mask: list[int], unit: _Unit) -> tuple[int, int]:
        for vertex, keep in self.args:
            if mask[vertex] & keep & self.bit and (not self.built or vertex in unit.built):
                return self.bit, vertex
        return 0, -1


class _Hop:
    __slots__ = ("name", "targets", "args", "offset", "result")

    def __init__(self, name: str, targets: list[Any], args: list[int | None], offset: int, result: int) -> None:
        self.name = name
        self.targets = targets
        self.args = args
        self.offset = offset
        self.result = result


class _Unit:
    """The graph of one function and everything written inside it."""

    def __init__(self, file: _File, fn: Any, rooted: bool, follow: bool) -> None:
        self.file = file
        self.fn = fn
        self.follow = follow
        self.graph = Graph()
        self.sinks: list[_Sink] = []
        self.hops: list[_Hop] = []
        self.returns: dict[int, list[tuple[int, int]]] = {}
        self.built: set[int] = set()
        self.root_sources: list[int] = []
        self._val: dict[int, int] = {}
        self._desc: dict[int, str] = {}
        self._chain: dict[int, tuple[str, tuple[str, ...]]] = {}
        self._locals: dict[str, list[Any]] = {}
        self._guarded: dict[int, frozenset[int]] = {}
        self._guarded_returns: set[int] = set()
        self._roots: dict[str, list[tuple[str, ...]]] = {}
        self._root_vertices: dict[str, int] = {}
        # Per local function name: its definitions, then a vertex per parameter
        # position and one for what they return, shared by every call to it.
        self._local_shared: dict[str, tuple[list[Any], tuple[list[int], int]]] = {}
        self._param_cache: dict[int, list[Any]] = {}
        if rooted:
            params = _params(fn)
            if params:
                self._bind_root(params[0], (), [("params", "arguments")])
        order = self._prepass()
        file.spend(len(order))
        for node, owner in reversed(order):
            self._value(node, owner)
        for fns, (_params_seen, result) in self._local_shared.values():
            for local in fns:
                for vertex, keep in self.returns.get(local.id, ()):
                    self.graph.edge(vertex, result, keep)
        for call in self.hops:
            for index, arg in enumerate(call.args[:MAX_HELPER_PARAMS]):
                if arg is not None:
                    returned, _reached = file.summary_of(call.name, call.targets, index)
                    self.graph.edge(arg, call.result, returned)

    # -- helpers ----------------------------------------------------------------

    def bound_names(self, pattern: Any) -> list[str]:
        """Every name a parameter or declaration pattern binds."""
        names: list[str] = []
        stack = [pattern]
        while stack:
            node = stack.pop()
            kind = node.type
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                names.append(self.file.text(node, 128))
                continue
            if kind in _SKIP_IN_PATTERN:
                continue
            if kind in ("assignment_pattern", "object_assignment_pattern"):
                left = node.child_by_field_name("left")
                if left is not None:
                    stack.append(left)
                continue
            if kind == "pair_pattern":
                value = node.child_by_field_name("value")
                if value is not None:
                    stack.append(value)
                continue
            if kind in ("object_pattern", "array_pattern", "rest_pattern", "required_parameter", "optional_parameter"):
                stack.extend(reversed(_named(node)))
        return names

    def _bind_root(self, pattern: Any, path: tuple[str, ...], roots: list[tuple[str, ...]]) -> None:
        """Bind the names in `pattern`, which takes the value at `path` under a
        value whose members `roots` are tool arguments."""
        stack: list[tuple[Any, tuple[str, ...]]] = [(pattern, path)]
        while stack:
            node, at = stack.pop()
            kind = node.type
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                self._root_name(self.file.text(node, 128), at, roots)
            elif kind == "object_assignment_pattern":
                left = node.child_by_field_name("left")
                if left is not None:
                    stack.append((left, at))
            elif kind == "object_pattern" and len(at) < 6:
                for item in _named(node):
                    if item.type in ("shorthand_property_identifier_pattern", "object_assignment_pattern"):
                        left = item.child_by_field_name("left") if item.type == "object_assignment_pattern" else item
                        if left is not None:
                            stack.append((left, at + (self.file.text(left, 64),)))
                    elif item.type == "pair_pattern":
                        key, value = item.child_by_field_name("key"), item.child_by_field_name("value")
                        if key is not None and value is not None:
                            stack.append((value, at + (self.file.text(key, 64).strip("\"'"),)))

    def _root_name(self, name: str, at: tuple[str, ...], roots: list[tuple[str, ...]]) -> None:
        for root in roots:
            if at[: len(root)] == root:
                self.root_sources.append(self.graph.name(name))
            elif root[: len(at)] == at:
                self._roots.setdefault(name, []).append(root[len(at):])

    def _chain_of(self, node: Any) -> tuple[str, tuple[str, ...]] | None:
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            return self.file.text(node, 128), ()
        return self._chain.get(node.id)

    # -- the pre-pass: source order ---------------------------------------------

    def _prepass(self) -> list[tuple[Any, int]]:
        """Every node in source order with the function it sits in, and what the
        main pass needs in that order: the functions written inside, the names a
        declaration roots in the low-level request, and which values a
        containment check guards where they are used."""
        file = self.file
        order: list[tuple[Any, int]] = []
        active: dict[str, int] = {}
        ends: list[tuple[int, str]] = []
        # (node, function it sits in, end of the block an `if` condition guards or -1, end of the parent)
        stack: list[tuple[Any, int, int, int]] = [(self.fn, self.fn.id, -1, self.fn.end_byte)]
        while stack:
            node, owner, guard_end, parent_end = stack.pop()
            start = node.start_byte
            while ends and ends[0][0] < start:
                _end, name = heapq.heappop(ends)
                active[name] -= 1
            order.append((node, owner))
            kind = node.type
            inner = owner
            if kind in _FUNCTIONS and node.id != self.fn.id:
                inner = node.id
                guard_end = -1
                if kind in ("function_declaration", "generator_function_declaration"):
                    name = node.child_by_field_name("name")
                    if name is not None:
                        self._locals.setdefault(file.text(name, 128), []).append(node)
            elif kind == "variable_declarator":
                self._declare(node)
            elif kind == "call_expression":
                self._guard_call(node, guard_end, active, ends)
            elif kind == "return_statement" and active:
                value = _named(node)
                if value and value[0].type == "identifier" and active.get(file.text(value[0], 128), 0) > 0:
                    self._guarded_returns.add(node.id)
            for child in reversed(node.children):
                if not child.is_named or child.type == "comment":
                    continue  # punctuation, keywords and comments carry no value
                if kind == "if_statement":
                    is_condition = child.start_byte == getattr(node.child_by_field_name("condition"), "start_byte", -1)
                    stack.append((child, inner, parent_end if is_condition else -1, node.end_byte))
                else:
                    stack.append((child, inner, guard_end, node.end_byte))
        return order

    def _guard_call(self, node: Any, guard_end: int, active: dict[str, int], ends: list[tuple[int, str]]) -> None:
        """A call in an `if` condition that checks containment opens a guard on
        the names it checks until `guard_end`; a call made while one is open
        records which of its first two arguments it guards."""
        if guard_end >= 0:
            for name in self._checked(node):
                active[name] = active.get(name, 0) + 1
                heapq.heappush(ends, (guard_end, name))
        if active:
            guarded = self._guarded_args(node, active)
            if guarded:
                self._guarded[node.id] = guarded

    def _declare(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if name is None or value is None:
            return
        if value.type in _FUNCTION_VALUES and name.type == "identifier":
            self._locals.setdefault(self.file.text(name, 128), []).append(value)
            return
        if not self._roots:
            return
        chain = self._chain_text(value)
        if chain is None or chain[0] not in self._roots:
            return
        base, path = chain
        roots = self._roots[base]
        if name.type == "identifier":
            self._root_name(self.file.text(name, 128), path, roots)
        else:
            self._bind_root(name, path, roots)

    def _chain_text(self, node: Any) -> tuple[str, tuple[str, ...]] | None:
        """`(base, (members...))` of a member chain, read from its text (the
        pre-pass runs before the main pass has built `_chain`)."""
        parts: list[str] = []
        current = node
        for _ in range(6):
            current = _unwrap(current)
            if current is None:
                return None
            if current.type == "identifier":
                parts.reverse()
                return self.file.text(current, 128), tuple(parts)
            if current.type != "member_expression":
                return None
            prop = current.child_by_field_name("property")
            if prop is None:
                return None
            parts.append(self.file.text(prop, 64))
            current = current.child_by_field_name("object")
        return None

    def _checked(self, call: Any) -> list[str]:
        """Names a containment check in an `if` condition reads."""
        fn = call.child_by_field_name("function")
        if fn is None:
            return []
        if fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            obj = _unwrap(fn.child_by_field_name("object"))
            if prop is not None and self.file.text(prop, 64) == "startsWith":
                return [self.file.text(obj, 128)] if obj is not None and obj.type == "identifier" else []
            name = self.file.text(prop, 64) if prop is not None else ""
        elif fn.type == "identifier":
            name = self.file.text(fn, 64)
        else:
            return []
        if not _CONTAINMENT_NAME_RE.search(name):
            return []
        return [self.file.text(arg, 128) for arg in _args(call) if arg.type == "identifier"]

    def _guarded_args(self, call: Any, active: dict[str, int]) -> frozenset[int]:
        guarded = set()
        for index, arg in enumerate(_args(call)[:2]):
            if arg.type == "identifier" and active.get(self.file.text(arg, 128), 0) > 0:
                guarded.add(index)
        return frozenset(guarded)

    # -- the main pass: each node after its children ----------------------------

    def _v(self, node: Any | None) -> int | None:
        return None if node is None else self._val.get(node.id)

    def _set(self, node: Any, vertex: int | None) -> None:
        if vertex is not None:
            self._val[node.id] = vertex

    def _join(self, node: Any, parts: Iterable[tuple[int | None, int]], new: bool = False) -> None:
        """`node`'s value is built from `parts`: (vertex, bits kept). One part
        kept whole is that part's own vertex, unless `new` asks for one."""
        live = [(vertex, keep) for vertex, keep in parts if vertex is not None and keep]
        if not live:
            return
        if len(live) == 1 and live[0][1] == ALL and not new:
            self._val[node.id] = live[0][0]
            return
        out = self.graph.vertex()
        for vertex, keep in live:
            self.graph.edge(vertex, out, keep)
        self._val[node.id] = out

    def _bind(self, target: Any | None, vertex: int | None) -> None:
        if target is None or vertex is None:
            return
        target = _unwrap(target)
        if target is None:
            return
        if target.type == "identifier":
            self.graph.edge(vertex, self.graph.name(self.file.text(target, 128)))
        elif target.type in ("member_expression", "subscript_expression"):
            # `opts.cmd = value`: the object now holds it.
            base = target
            while base is not None and base.type in ("member_expression", "subscript_expression"):
                base = _unwrap(base.child_by_field_name("object"))
            if base is not None and base.type == "identifier":
                self.graph.edge(vertex, self.graph.name(self.file.text(base, 128)))
        else:
            for name in self.bound_names(target):
                self.graph.edge(vertex, self.graph.name(name))

    def _value(self, node: Any, owner: int) -> None:
        kind = node.type
        file = self.file
        if kind in ("identifier", "shorthand_property_identifier"):
            self._val[node.id] = self.graph.name(file.text(node, 128))
        elif kind in _UNWRAP or kind in ("spread_element", "template_substitution", "sequence_expression"):
            named = _named(node)
            if named:
                last = kind in ("sequence_expression", "type_assertion")
                self._set(node, self._v(named[-1] if last else named[0]))
        elif kind == "pair":
            self._set(node, self._v(node.child_by_field_name("value")))
        elif kind == "subscript_expression":
            self._set(node, self._v(node.child_by_field_name("object")))
        elif kind == "member_expression":
            self._member(node)
        elif kind in ("call_expression", "new_expression"):
            self._call(node)
        elif kind == "template_string":
            self._template(node)
        elif kind == "string":
            self._desc[node.id] = (file.string_value(node, _DESC_CAP) or "")[:_DESC_CAP]
        elif kind == "binary_expression":
            self._binary(node)
        elif kind == "ternary_expression":
            self._join(node, ((self._v(node.child_by_field_name(f)), ALL) for f in ("consequence", "alternative")))
        elif kind in ("array", "object"):
            self._join(node, ((self._v(child), ALL) for child in _named(node)))
        elif kind in _BINDING_KINDS:
            self._binding(node, kind)
        elif kind in ("return_statement", "arrow_function"):
            self._returned(node, kind, owner)

    def _binding(self, node: Any, kind: str) -> None:
        """An assignment, a declaration or a `for...of`: the target takes the value."""
        if kind == "for_in_statement":
            self._bind(node.child_by_field_name("left"), self._v(node.child_by_field_name("right")))
            return
        target_field, value_field = ("name", "value") if kind == "variable_declarator" else ("left", "right")
        value = self._v(node.child_by_field_name(value_field))
        target = node.child_by_field_name(target_field)
        self._bind(target, value)
        if value is not None and value in self.built:
            self._built_name(target)
        if kind != "variable_declarator":
            self._set(node, value)

    def _returned(self, node: Any, kind: str, owner: int) -> None:
        """What a function returns: a `return` statement's value, or an arrow
        function's expression body, keyed by the function it belongs to."""
        if kind == "return_statement":
            named = _named(node)
            vertex = self._v(named[0]) if named else None
            if vertex is not None:
                keep = ALL & ~PATH if node.id in self._guarded_returns else ALL
                self.returns.setdefault(owner, []).append((vertex, keep))
            return
        body = node.child_by_field_name("body")
        if body is not None and body.type != "statement_block":
            vertex = self._v(body)
            if vertex is not None:
                self.returns.setdefault(node.id, []).append((vertex, ALL))

    def _built_name(self, target: Any | None) -> None:
        target = _unwrap(target)
        if target is not None and target.type == "identifier":
            self.built.add(self.graph.name(self.file.text(target, 128)))

    def _member(self, node: Any) -> None:
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        chain = self._chain_of(obj)
        if chain is not None and prop is not None and len(chain[1]) < 6:
            chain = (chain[0], chain[1] + (self.file.text(prop, 64),))
            self._chain[node.id] = chain
            roots = self._roots.get(chain[0])
            if roots:
                for root in roots:
                    if chain[1][: len(root)] == root:
                        label = ".".join((chain[0], *root))
                        vertex = self._root_vertices.get(label)
                        if vertex is None:
                            vertex = self._root_vertices[label] = self.graph.vertex(label)
                            self.root_sources.append(vertex)
                        self._val[node.id] = vertex
                        return
                    if root[: len(chain[1])] == chain[1]:
                        return
        self._set(node, self._v(obj))

    def _template(self, node: Any) -> None:
        desc = ""
        fixed = False
        parts: list[tuple[int | None, int]] = []
        substituted = False
        for child in node.children:
            if child.type == "template_substitution":
                substituted = True
                parts.append((self._v(child), ALL & ~HTTP if fixed else ALL))
                if len(desc) < _DESC_CAP:
                    desc += "\x00"
            elif child.type in ("string_fragment", "escape_sequence") and len(desc) < _DESC_CAP:
                desc += self.file.text(child, _DESC_CAP)
            if not fixed and _FIXED_HOST_RE.match(desc):
                fixed = True
        self._desc[node.id] = desc[:_DESC_CAP]
        self._join(node, parts, new=True)
        vertex = self._val.get(node.id)
        if substituted and vertex is not None:
            self.built.add(vertex)

    def _binary(self, node: Any) -> None:
        operator = node.child_by_field_name("operator")
        op = operator.type if operator is not None else ""
        if op not in _CARRY_OPERATORS:
            return
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        keep_right = ALL
        if op == "+":
            left_desc = self._desc.get(left.id, "\x00") if left is not None else "\x00"
            right_desc = self._desc.get(right.id, "\x00") if right is not None else "\x00"
            if _FIXED_HOST_RE.match(left_desc):
                keep_right = ALL & ~HTTP
            self._desc[node.id] = (left_desc + right_desc)[:_DESC_CAP]
        self._join(node, ((self._v(left), ALL), (self._v(right), keep_right)), new=op == "+")
        vertex = self._val.get(node.id)
        if op == "+" and vertex is not None and any(
            _unwrap(side) is not None and _unwrap(side).type in ("string", "template_string", "binary_expression")
            for side in (left, right)
        ):
            self.built.add(vertex)

    def _call(self, node: Any) -> None:
        file = self.file
        is_new = node.type == "new_expression"
        fn = node.child_by_field_name("constructor" if is_new else "function")
        raw_args = node.child_by_field_name("arguments")
        if fn is None or (raw_args is not None and raw_args.type == "template_string"):
            return  # a tagged template passes its values as parameters
        args = _args(node)
        resolved = file.canonical(fn)
        if resolved is not None and self._known_call(node, resolved, is_new, args):
            return
        fn = _unwrap(fn)
        if fn is None or is_new:
            return
        if fn.type == "identifier":
            name = file.text(fn, 128)
            if name in self._locals:
                self._local_call(node, name, self._locals[name], args)
            elif self.follow and name in file.functions and name not in file.imports:
                self._hop(node, name, file.functions[name], args)
        elif fn.type == "member_expression":
            self._method_call(node, fn, args)

    def _known_call(self, node: Any, resolved: tuple[str, str], is_new: bool, args: list[Any]) -> bool:
        """A call the import index resolves to a sink, a sanitizer or a function
        that passes its argument through; False for any other."""
        spec = _SINKS.get(resolved)
        if spec is not None and (not is_new or resolved[1] in ("Function", "Script")):
            self._sink(node, spec[0], spec[1], spec[2], args, int(node.start_point[0]) + 1)
            return True
        clear = _CLEARS.get(resolved)
        if clear is None and resolved[0] == "" and resolved[1].startswith("Math."):
            clear = ALL
        if clear is not None:
            self._join(node, ((self._v(arg), ALL & ~clear) for arg in args))
            return True
        if resolved in _PASSES:
            self._join(node, ((self._v(arg), ALL) for arg in (args[:1] if resolved[1] == "URL" else args)))
            return True
        return False

    def _method_call(self, node: Any, fn: Any, args: list[Any]) -> None:
        """`<receiver>.<method>(...)` the import index did not resolve: a
        `this` method, a sink known by its method name, a schema validator, or
        a method whose result carries its receiver."""
        file = self.file
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        method = file.text(prop, 64) if prop is not None else ""
        if obj is not None and obj.type == "this" and method in file.methods:
            if self.follow:
                self._hop(node, f"this.{method}", file.methods[method], args)
            return
        sink = _METHOD_SINKS.get(method)
        if sink is None and method == "unsafe" and obj is not None and file.text(obj, 16) == "sql":
            sink = (SQL, "arg0")
        if sink is not None:
            self._sink(node, sink[0], sink[1], f".{method}", args, int(node.start_point[0]) + 1)
            return
        receiver = self._v(obj)
        if method in _PARSE_METHODS:
            self._join(node, ((self._v(arg), ALL) for arg in args))
            return
        if receiver is None or method in _NON_CARRY_METHODS:
            return
        if method in _CALLBACK_METHODS and args:
            callback = _unwrap(args[0])
            if callback is not None and callback.type in _FUNCTION_VALUES:
                params = _params(callback)
                if params:
                    self._bind(params[0], receiver)
        self._val[node.id] = receiver

    def _local_call(self, node: Any, name: str, fns: list[Any], args: list[Any]) -> None:
        """A call to a function written inside this unit: each argument reaches
        the parameter in its position, through one vertex per name and position
        that every call shares, so many calls and many definitions cost their
        sum, not their product."""
        shared = self._local_shared.get(name)
        if shared is None:
            shared = self._local_shared[name] = (fns, ([], self.graph.vertex()))
        positions, result = shared[1]
        for index, arg in enumerate(args):
            while len(positions) <= index:
                vertex = self.graph.vertex()
                at = len(positions)
                positions.append(vertex)
                for local in fns:
                    params = self._params_of(local)
                    if at < len(params):
                        self._bind(params[at], vertex)
            self.graph.edge(self._v(arg), positions[index])
        self._val[node.id] = result

    def _params_of(self, fn: Any) -> list[Any]:
        found = self._param_cache.get(fn.id)
        if found is None:
            found = self._param_cache[fn.id] = _params(fn)
        return found

    def _hop(self, node: Any, name: str, targets: list[Any], args: list[Any]) -> None:
        values = [self._v(arg) for arg in args]
        if not any(vertex is not None for vertex in values):
            return
        result = self.graph.vertex()
        self._val[node.id] = result
        self.hops.append(_Hop(name, targets, values, node.start_byte, result))

    def _sink(self, node: Any, bit: int, rule: str, label: str, args: list[Any], line: int) -> None:
        guarded = self._guarded.get(node.id, frozenset())
        keep = [ALL & ~PATH if index in guarded else ALL for index in range(len(args))]
        values: list[tuple[int, int]] = []

        def add(arg: Any | None, index: int = 0) -> None:
            vertex = self._v(arg)
            if vertex is not None:
                values.append((vertex, keep[index] if index < len(keep) else ALL))

        if not args:
            return
        if rule in ("arg0", "sqlbuilt"):
            add(args[0])
        elif rule == "args01":
            add(args[0])
            if len(args) > 1:
                add(args[1], 1)
        elif rule == "any":
            for index, arg in enumerate(args):
                add(arg, index)
        elif rule == "proc":
            add(args[0])
            if any(self._shell_option(arg) for arg in args[1:]):
                for index, arg in enumerate(args[1:], 1):
                    add(arg, index)
            elif len(args) > 1:
                argv = _unwrap(args[1])
                if argv is not None and argv.type == "array":
                    for element in self._shell_command(args[0], _named(argv)):
                        add(element, 1)
        elif rule == "bun":
            first = _unwrap(args[0])
            if first is not None and first.type == "object":
                first = _unwrap(self.file._property(first, "cmd"))
            if first is not None and first.type == "array":
                elements = _named(first)
                if elements:
                    add(elements[0])
                    for element in self._shell_command(elements[0], elements[1:]):
                        add(element)
            else:
                add(first)
        elif rule == "url":
            first = _unwrap(args[0])
            if first is not None and first.type == "object":
                for key in ("url", "baseURL", "host", "hostname"):
                    add(self.file._property(first, key))
            else:
                add(args[0])
        if not values:
            return
        self.sinks.append(_Sink(bit, label, line, node.start_byte, values, rule == "sqlbuilt"))

    def _shell_option(self, arg: Any) -> bool:
        value = _unwrap(self.file._property(arg, "shell"))
        return value is not None and value.type in ("true", "string", "template_string")

    def _shell_command(self, program: Any, argv: list[Any]) -> list[Any]:
        """The arguments of an argument array a shell named as the program runs
        as a command (`spawn("sh", ["-c", command])`); none for any other
        program, or one named through a variable."""
        name = self.file.string_value(program, 256)
        if name is None:
            return []
        base = re.split(r"[\\/]", name.strip())[-1].lower()
        if base.endswith(".exe"):
            base = base[:-4]
        if base in _POSIX_SHELLS:
            script = self._posix_script(argv)
            return [script] if script is not None else []
        texts = [self.file.string_value(element, _SHELL_FLAG_CAP) for element in argv]
        if base in _CMD_SHELLS:
            for index, text in enumerate(texts):
                if text is None or not text.startswith("/"):
                    return []
                if text.lower() in _CMD_COMMAND_FLAGS:
                    return argv[index + 1:]
        elif base in _POWERSHELLS:
            for index, text in enumerate(texts):
                lowered = text.lower() if text is not None else None
                if lowered in _POWERSHELL_FILE_FLAGS:
                    return []
                if lowered in _POWERSHELL_COMMAND_FLAGS:
                    return argv[index + 1:]
        return []

    def _posix_script(self, argv: list[Any]) -> Any | None:
        """The argument a POSIX shell runs as its script: the first operand after
        a `-c`, found only while every argument before it is an option written
        as a string (or an option's value)."""
        flagged = value_next = ended = False
        for element in argv:
            if value_next:
                value_next = False
                continue
            text = self.file.string_value(element, _SHELL_FLAG_CAP)
            if ended or text is None or not text.startswith(("-", "+")):
                return element if flagged else None
            if text in ("-", "--"):
                ended = True
            elif text in _POSIX_VALUE_OPTIONS:
                value_next = True
            elif _POSIX_SCRIPT_FLAG_RE.match(text):
                flagged = True
        return None
