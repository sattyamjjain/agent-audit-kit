"""Where a Python file's tools take the caller's input: its tool entry points.

`taint_analysis` reads a function's parameters as the caller's input only when
the function is a tool, and it used to know a tool by six decorator names
matched exactly (`@tool`, `@mcp.tool`, `@server.tool`, ...). So `@app.tool()`
on a FastMCP instance named `app` was no tool, and neither were the tools of
the agent frameworks that register a function by a call rather than a
decorator. This module finds them all, in one walk of the file.

A framework's own object is known by what the file imports it as (the map
`taint_analysis._import_names` builds): `FastMCP` from `mcp.server.fastmcp` or
`fastmcp`, `Agent` from `pydantic_ai`, `FunctionTool` from `google.adk.tools`.
A receiver (`app` in `@app.tool()`) counts when every binding the file makes of
the name, in any scope, is a call of that framework's constructor or a
parameter annotated with its class (`def register(app: FastMCP)`). A function
handed over by a call counts when it is named (`FunctionTool(func=search)`) and
defined in the same file, outside a class body; a lambda, an attribute
(`tools=[helpers.search]`) or an imported function is not followed.

Each entry also names the parameters the framework fills in itself (`ctx:
Context`, `RunContextWrapper`, LangChain's `InjectedState`), which are not the
caller's input.

`_ssrf_reach` reads tools by a model of its own, kept as it was: its three
helpers (`registered_by_call`, `is_function_tool`, `class_tool_methods`) live
here too, so the class-tool walk and the `@function_tool` check are shared, and
it imports them unchanged.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from collections.abc import Iterable, Mapping

from ._helpers import walk_nodes

# ---- The decorator names taint_analysis has always read ----

TOOL_DECORATORS: frozenset[str] = frozenset({
    "tool",
    "mcp.tool",
    "server.tool",
    "langchain.tools.tool",
    "crewai.tool",
    "autogen.tool",
})


def _get_decorator_name(decorator: ast.expr) -> str:
    """Extract the full dotted name from a decorator node.

    Handles:
      - ``@tool``                -> "tool"
      - ``@mcp.tool``           -> "mcp.tool"
      - ``@server.tool()``      -> "server.tool"
      - ``@langchain.tools.tool`` -> "langchain.tools.tool"
    """
    node = decorator
    # Unwrap Call nodes: @tool() -> tool, @server.tool() -> server.tool
    if isinstance(node, ast.Call):
        node = node.func
    return dotted_name(node)


def _is_tool_function(func_def: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if the function is decorated with a recognised tool decorator."""
    for deco in func_def.decorator_list:
        name = _get_decorator_name(deco)
        if name in TOOL_DECORATORS:
            return True
    return False


def _is_call_tool_handler(func_def: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True for the low-level MCP SDK's tool handler, ``@<server>.call_tool()``.

    `mcp.server.lowlevel.Server` registers no function per tool. It calls one
    handler with the requested tool's name and the caller's `arguments` dict,
    so that handler is where every tool's input arrives. It was not an entry
    point here, and `subprocess.run(arguments["cmd"], shell=True)` inside it
    scanned clean.

    Any receiver counts. The SDK's own examples name the server `server` and
    `app`, and unlike `.tool`, a decorator name other agent frameworks use too,
    `call_tool` as a decorator belongs to this API.
    """
    for deco in func_def.decorator_list:
        if _get_decorator_name(deco).endswith(".call_tool"):
            return True
    return False


def dotted_name(node: ast.AST) -> str:
    """`a.b.c` for a name or an attribute chain on one, else the empty string's tail."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


# ---- `_ssrf_reach`'s model, moved here unchanged ----


def registered_by_call(tree: ast.AST) -> set[str]:
    """Names of functions the file registers as tools by a call rather than a
    decorator: passed to `add_tool(...)` (FastMCP, the MCP SDK), handed over as
    `func=` (`StructuredTool.from_function(func=fetch)`, LangChain's
    `Tool(name, func=fetch, ...)`) or as `from_function`'s first argument."""
    names: set[str] = set()
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = dotted_name(node.func).rpartition(".")[2]
        given = [kw.value for kw in node.keywords if kw.arg == "func"]
        if callee in ("add_tool", "from_function") and node.args:
            given.append(node.args[0])
        if callee == "add_tool":
            given.extend(kw.value for kw in node.keywords if kw.arg in ("fn", "function", "tool"))
        names.update(item.id for item in given if isinstance(item, ast.Name))
    return names


def is_function_tool(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Decorated `@function_tool`, the OpenAI Agents SDK's tool decorator,
    bare or called (`@function_tool(name_override=...)`)."""
    for decorator in func.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if dotted_name(target).rpartition(".")[2] == "function_tool":
            return True
    return False


#: The bases a class-based tool extends, LangChain's and CrewAI's `BaseTool`
#: and LangChain's `StructuredTool`, and the methods it runs the caller's input
#: through: `_run` and `_arun`, which a tool writes, and `run` and `arun`,
#: which it may override.
TOOL_CLASS_BASES = frozenset({"BaseTool", "StructuredTool"})
TOOL_CLASS_METHODS = frozenset({"_run", "_arun", "run", "arun"})
#: A smolagents tool: `Tool` is too common a name to read alone, so it counts when the file
#: imports it from smolagents or the class carries the attributes smolagents requires. Its own
#: `default_tools.py` imports `from .tools import Tool`.
SMOLAGENTS_BASES = frozenset({"Tool", "PipelineTool"})
SMOLAGENTS_ATTRIBUTES = frozenset({"inputs", "output_type"})


def base_name(node: ast.AST) -> str:
    """The name a class base is written as: `Base`, `tools.Base`, with a
    subscript dropped (`BaseTool[dict]`). A tool base read through a module
    keeps only its last part, so `langchain.tools.BaseTool` is `BaseTool`."""
    if isinstance(node, ast.Subscript):
        node = node.value
    name = dotted_name(node)
    last = name.rpartition(".")[2]
    return last if last in TOOL_CLASS_BASES or last in SMOLAGENTS_BASES else name


def class_tool_methods(tree: ast.AST) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]]:
    """The tool methods of the file's class tools, each with its framework
    (`langchain` for a `BaseTool` or `StructuredTool` method, `smolagents` for
    a `forward`): the classes whose bases reach `BaseTool` or `StructuredTool`,
    named in place (`BaseTool`, `tools.BaseTool`, `BaseTool[dict]`), under a
    name the file imports or assigns it as (`from langchain.tools import
    BaseTool as LCTool`, `LCTool = tools.BaseTool`), or through classes the
    file defines (`class Search(Base)` with `class Base(BaseTool)`).

    Only a class whose own bases named `BaseTool` used to count, so an
    indirect subclass, a `StructuredTool` subclass and an aliased or
    subscripted base had no caller input, where the old name list fired on
    their `query`. A base another file defines is not followed. The names
    the file's classes and aliases build on are walked once, out from the
    tool bases, so classes that each extend the last cost no more than their
    number, and classes that extend each other end. A smolagents tool's `forward`
    counts the same way (`SMOLAGENTS_BASES`)."""
    classes: list[ast.ClassDef] = []
    imports_smolagents = False
    # a name -> the classes and aliases the file writes on top of it
    built_on: dict[str, list[str]] = {}
    for node in walk_nodes(tree):
        if isinstance(node, ast.ClassDef):
            classes.append(node)
            for base in node.bases:
                built_on.setdefault(base_name(base), []).append(node.name)
        elif isinstance(node, ast.ImportFrom):
            imports_smolagents = imports_smolagents or (node.module or "").partition(".")[0] == "smolagents"
            for alias in node.names:
                if alias.asname:
                    built_on.setdefault(alias.name, []).append(alias.asname)
        elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.Name, ast.Attribute)):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    built_on.setdefault(base_name(node.value), []).append(target.id)
    tool_names = _built_on(built_on, TOOL_CLASS_BASES)
    smolagents_names = _built_on(built_on, SMOLAGENTS_BASES)
    found: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]] = []
    for node in classes:
        langchain = any(base_name(base) in tool_names for base in node.bases)
        smolagents = any(base_name(base) in smolagents_names for base in node.bases) \
            and (imports_smolagents or SMOLAGENTS_ATTRIBUTES <= _class_attributes(node))
        for item in node.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if langchain and item.name in TOOL_CLASS_METHODS:
                found.append((item, "langchain"))
            elif smolagents and item.name == "forward":
                found.append((item, "smolagents"))
    return found


def _built_on(built_on: dict[str, list[str]], roots: frozenset[str]) -> set[str]:
    """`roots` and every name the file's classes and aliases write on top of them."""
    names = set(roots)
    stack = list(roots)
    while stack:
        for name in built_on.get(stack.pop(), []):
            if name not in names:
                names.add(name)
                stack.append(name)
    return names


def _class_attributes(node: ast.ClassDef) -> set[str]:
    out: set[str] = set()
    for item in node.body:
        targets = item.targets if isinstance(item, ast.Assign) else [item.target] if isinstance(item, ast.AnnAssign) else []
        out.update(t.id for t in targets if isinstance(t, ast.Name))
    return out


# ---- Entry points ----


@dataclass
class PyEntry:
    """One function whose parameters are a tool caller's input.

    `kind` is how the file makes it a tool: `decorator`, `call` (handed to a
    registration call), `class-method` (a class tool's `_run` or `forward`) or
    `call_tool` (the low-level SDK's dispatcher). `excluded_params` are the
    parameters the framework fills in itself.
    """

    func: ast.FunctionDef | ast.AsyncFunctionDef
    framework: str
    kind: str
    excluded_params: frozenset[str]

    @property
    def per_tool(self) -> bool:
        """AAK-TAINT-007 and -008 describe one decorated tool: not a call-form
        or class-method registration, a resource template or a dispatcher."""
        return self.kind == "decorator" and self.framework != "fastmcp-resource"


#: The annotations of the parameters each framework fills in itself, read by
#: their last dotted part, bare, subscripted, inside `Optional`, `Union`, `|`
#: or `Annotated` (whose metadata counts too), or in a string.
_INJECTED_TYPES: dict[str, frozenset[str]] = {
    "fastmcp": frozenset({"Context"}),
    "openai-agents": frozenset({"RunContextWrapper", "ToolContext"}),
    "pydantic-ai": frozenset({"RunContext"}),
    "google-adk": frozenset({"ToolContext", "Context"}),
    "llamaindex": frozenset({"Context"}),
    "langchain": frozenset({"InjectedState", "InjectedStore", "InjectedToolCallId", "InjectedToolArg", "RunnableConfig"}),
}
#: Parameters a framework fills in by name, whatever their annotation: ADK
#: passes its context to `tool_context` and a live stream to `input_stream`.
_INJECTED_NAMES: dict[str, frozenset[str]] = {"google-adk": frozenset({"tool_context", "input_stream"})}
_WRAPPERS = frozenset({"Optional", "Union", "Annotated"})
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: Callee names a registration call can end in, so a call that can register
#: nothing is passed over at once.
_REGISTRATION_NAMES = frozenset({
    "add_tool", "tool", "from_function", "from_defaults", "function_tool",
    "FunctionTool", "Tool", "StructuredTool", "Agent", "LlmAgent", "ReAct",
})
#: A FastMCP resource template's parameters: `{name}`, and FastMCP's `{name*}`.
_TEMPLATE_FIELD = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\*?\}")


def _annotation_heads(annotation: ast.expr | None) -> set[str]:
    """The type names an annotation is written with (see `_INJECTED_TYPES`)."""
    heads: set[str] = set()
    stack: list[ast.AST] = [] if annotation is None else [annotation]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            heads.update(_IDENTIFIER.findall(node.value))
        elif isinstance(node, (ast.Name, ast.Attribute)):
            heads.add(dotted_name(node).rpartition(".")[2])
        elif isinstance(node, ast.Call):
            heads.add(dotted_name(node.func).rpartition(".")[2])
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            stack.extend((node.left, node.right))
        elif isinstance(node, ast.Subscript):
            head = dotted_name(node.value).rpartition(".")[2]
            heads.add(head)
            if head in _WRAPPERS:
                inner = node.slice
                stack.extend(inner.elts if isinstance(inner, ast.Tuple) else [inner])
    return heads


def _excluded(func: ast.FunctionDef | ast.AsyncFunctionDef, framework: str, first: bool = False) -> frozenset[str]:
    """The parameters of `func` that `framework` fills in, and its first
    positional parameter when `first` (Pydantic AI's `@agent.tool` context)."""
    args = func.args
    positional = args.posonlyargs + args.args
    types = _INJECTED_TYPES.get(framework, frozenset())
    names = set(_INJECTED_NAMES.get(framework, frozenset()))
    if first and positional:
        names.add(positional[0].arg)
    out = {
        arg.arg for arg in positional + args.kwonlyargs
        if arg.arg in names or (types and types & _annotation_heads(arg.annotation))
    }
    return frozenset(out)


def _resolve(node: ast.AST, imported: Mapping[str, str]) -> str:
    """The dotted path `node` names through the file's imports, or ''."""
    name = dotted_name(node)
    head, dot, rest = name.partition(".")
    path = imported.get(head) if head else None
    return path + dot + rest if path else ""


def _server_class(path: str) -> str | None:
    """The framework whose receivers `path`'s class makes: FastMCP's server,
    or a Pydantic AI agent."""
    parts = path.split(".")
    if parts[0] in ("fastmcp", "mcp") and parts[-1] == "FastMCP":
        return "fastmcp"
    if parts[0] == "pydantic_ai" and parts[-1] == "Agent":
        return "pydantic-ai"
    return None


def _annotation_class(annotation: ast.expr | None, imported: Mapping[str, str]) -> str | None:
    if isinstance(annotation, ast.Subscript):
        annotation = annotation.value
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        text = annotation.value.partition("[")[0].strip()
        head, dot, rest = text.partition(".")
        path = imported.get(head)
        return _server_class(path + dot + rest) if path else None
    return _server_class(_resolve(annotation, imported)) if annotation is not None else None


#: Attributes a receiver is called or decorated through (`@app.tool`,
#: `app.add_tool(f)`), which make the file's bindings worth reading.
_RECEIVER_ATTRS = frozenset({"tool", "tool_plain", "resource", "add_tool"})
#: Names a class tool's base chain must start from (`class_tool_methods`).
_CLASS_TOOL_ROOTS = TOOL_CLASS_BASES | SMOLAGENTS_BASES


def _tail(node: ast.expr) -> str:
    """The last name of a callee, without building its dotted path."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _receiver_attr(node: ast.expr) -> bool:
    """`<name>.tool`, `<name>.add_tool` and the like."""
    return isinstance(node, ast.Attribute) and node.attr in _RECEIVER_ATTRS and isinstance(node.value, ast.Name)


class _File:
    """What one walk of the file holds for the entry points (see the module docstring).

    Most Python files register no tool, so the walk is kept to a type check per
    node, and what only some files need is read after it, only for them: the
    bindings of every name when a decorator or call goes through a receiver
    (`@app.tool`), and the class tools when a tool base is named.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        self.by_name: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        self.calls: list[ast.Call] = []
        self.names_tool_base = False
        self.uses_receiver = False
        methods: set[int] = set()
        for node in walk_nodes(tree):
            if isinstance(node, ast.Name):
                if node.id in _CLASS_TOOL_ROOTS:
                    self.names_tool_base = True
            elif isinstance(node, ast.Call):
                inner = node.func.func if isinstance(node.func, ast.Call) else node.func
                if _tail(inner) in _REGISTRATION_NAMES:
                    self.calls.append(node)
                    self.uses_receiver = self.uses_receiver or _receiver_attr(inner)
            elif isinstance(node, ast.Attribute):
                if node.attr in _CLASS_TOOL_ROOTS:
                    self.names_tool_base = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.append(node)
                if id(node) not in methods:
                    self.by_name.setdefault(node.name, []).append(node)
                for deco in node.decorator_list:
                    if _receiver_attr(deco.func if isinstance(deco, ast.Call) else deco):
                        self.uses_receiver = True
            elif isinstance(node, ast.ClassDef):
                methods.update(id(item) for item in node.body)
            elif isinstance(node, ast.alias):
                if node.name in _CLASS_TOOL_ROOTS:
                    self.names_tool_base = True

    def receivers(self, imported: Mapping[str, str]) -> dict[str, str]:
        """name -> framework for every name all of whose bindings make one
        (none when nothing goes through a receiver)."""
        if not self.uses_receiver:
            return {}
        out: dict[str, str] = {}
        for name, ways in _bindings(self.tree).items():
            framework: str | None = None
            for how in ways:
                if how is None:
                    framework = None
                elif how[0] == "annotation":
                    framework = _annotation_class(how[1], imported)
                else:
                    framework = _server_class(_resolve(how[1], imported))
                if framework is None or out.get(name, framework) != framework:
                    out.pop(name, None)
                    break
                out[name] = framework
        return out


def _bindings(tree: ast.Module) -> dict[str, list[tuple[str, ast.expr] | None]]:
    """A name -> how each binding of it, in any scope, is written: ("call",
    the callee) for `name = Ctor(...)`, ("annotation", its annotation) for an
    annotated parameter, or None for anything else."""
    bindings: dict[str, list[tuple[str, ast.expr] | None]] = {}
    ctor_targets: dict[int, ast.expr] = {}

    def bind(name: str, how: tuple[str, ast.expr] | None) -> None:
        bindings.setdefault(name, []).append(how)

    for node in walk_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bind(node.name, None)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
            # `ast.walk` reaches a statement before its targets.
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    ctor_targets[id(target)] = node.value.func
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            callee = ctor_targets.get(id(node))
            bind(node.id, None if callee is None else ("call", callee))
        elif isinstance(node, ast.arg):
            bind(node.arg, None if node.annotation is None else ("annotation", node.annotation))
        elif isinstance(node, ast.alias):
            bind(node.asname or node.name.split(".")[0], None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bind(node.name, None)
        elif type(node).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):
            # Read by name: the `match` nodes are 3.10, and this runs on 3.9.
            for captured in (getattr(node, "name", None), getattr(node, "rest", None)):
                if isinstance(captured, str):
                    bind(captured, None)
    return bindings


def _arguments(call: ast.Call, positions: Iterable[int], keywords: Iterable[str]) -> list[ast.expr]:
    keys = set(keywords)
    values = [call.args[i] for i in positions if i < len(call.args) and not isinstance(call.args[i], ast.Starred)]
    values.extend(kw.value for kw in call.keywords if kw.arg in keys)
    return values


def _listed(values: list[ast.expr]) -> list[ast.expr]:
    """The items of each list or tuple among `values` (a `tools=[...]` argument)."""
    out: list[ast.expr] = []
    for value in values:
        if isinstance(value, (ast.List, ast.Tuple)):
            out.extend(value.elts)
    return out


def _takes_ctx(call: ast.Call) -> bool:
    return any(
        kw.arg == "takes_ctx" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )


def _registration(
    call: ast.Call, receivers: dict[str, str], imported: Mapping[str, str]
) -> tuple[str, list[ast.expr], bool]:
    """(framework, the values it hands over as tools, whether parameter 0 is a
    context) for a registration call, or ('', [], False)."""
    func = call.func
    if isinstance(func, ast.Call):
        # `mcp.tool()(f)`, `mcp.tool(name="x")(f)`, `function_tool(...)(f)`
        inner = func.func
        if isinstance(inner, ast.Attribute) and inner.attr == "tool" and isinstance(inner.value, ast.Name) \
                and receivers.get(inner.value.id) == "fastmcp":
            return "fastmcp", _arguments(call, [0], ()), False
        if dotted_name(inner).rpartition(".")[2] == "function_tool":
            return "openai-agents", _arguments(call, [0], ()), False
        return "", [], False
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
            and receivers.get(func.value.id) == "fastmcp":
        if func.attr == "add_tool":
            return "fastmcp", _arguments(call, [0], ("fn",)), False
        if func.attr == "tool":
            return "fastmcp", _arguments(call, [0], ("name_or_fn",)), False
    if dotted_name(func).rpartition(".")[2] == "function_tool":
        return "openai-agents", _arguments(call, [0], ()), False
    parts = _resolve(func, imported).split(".")
    top, last = parts[0], parts[-1]
    owner = parts[-2] if len(parts) > 1 else ""
    if top in ("fastmcp", "mcp") and owner in ("Tool", "FunctionTool") and last == "from_function":
        return "fastmcp", _arguments(call, [0], ("fn",)), False
    if top == "pydantic_ai" and last == "Tool":
        return "pydantic-ai", _arguments(call, [0], ("function",)), _takes_ctx(call)
    if top == "pydantic_ai" and last == "Agent":
        return "pydantic-ai", _listed(_arguments(call, (), ("tools",))), False
    if parts[:2] == ["google", "adk"] and last in ("Agent", "LlmAgent"):
        return "google-adk", _listed(_arguments(call, (), ("tools",))), False
    if parts[:2] == ["google", "adk"] and last == "FunctionTool":
        return "google-adk", _arguments(call, [0], ("func",)), False
    if top == "llama_index" and owner == "FunctionTool" and last == "from_defaults":
        return "llamaindex", _arguments(call, [0], ("fn", "async_fn")), False
    if top == "dspy" and last == "Tool":
        return "dspy", _arguments(call, [0], ("func",)), False
    if top == "dspy" and last == "ReAct":
        return "dspy", _listed(_arguments(call, [1], ("tools",))), False
    if top.startswith("langchain") and owner in ("StructuredTool", "Tool") and last == "from_function":
        return "langchain", _arguments(call, [0], ("func", "coroutine")), False
    if top.startswith("langchain") and last in ("Tool", "StructuredTool"):
        return "langchain", _arguments(call, [1], ("func", "coroutine")), False
    return "", [], False


def _decorator_entry(
    func: ast.FunctionDef | ast.AsyncFunctionDef, receivers: dict[str, str], imported: Mapping[str, str]
) -> PyEntry | None:
    """The entry a decorator on `func` makes, if one does."""
    for deco in func.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            framework = receivers.get(target.value.id)
            if framework == "fastmcp" and target.attr == "tool":
                return PyEntry(func, "fastmcp", "decorator", _excluded(func, "fastmcp"))
            if framework == "fastmcp" and target.attr == "resource" and isinstance(deco, ast.Call):
                entry = _resource_entry(func, deco)
                if entry is not None:
                    return entry
            if framework == "pydantic-ai" and target.attr in ("tool", "tool_plain"):
                first = target.attr == "tool"
                return PyEntry(func, "pydantic-ai", "decorator", _excluded(func, "pydantic-ai", first=first))
        if dotted_name(target).rpartition(".")[2] == "function_tool":
            return PyEntry(func, "openai-agents", "decorator", _excluded(func, "openai-agents"))
    if _is_tool_function(func):
        langchain = any(
            _get_decorator_name(deco) == "langchain.tools.tool"
            or (_get_decorator_name(deco) == "tool" and imported.get("tool", "").startswith("langchain"))
            for deco in func.decorator_list
        )
        if langchain:
            return PyEntry(func, "langchain", "decorator", _excluded(func, "langchain"))
        return PyEntry(func, "tool-decorator", "decorator", frozenset())
    return None


def _resource_entry(func: ast.FunctionDef | ast.AsyncFunctionDef, deco: ast.Call) -> PyEntry | None:
    """A FastMCP resource template: the parameters its URI names are the
    caller's, every other one is not. None for a fixed URI."""
    uri = _arguments(deco, [0], ("uri",))
    if not uri or not isinstance(uri[0], ast.Constant) or not isinstance(uri[0].value, str):
        return None
    fields = set(_TEMPLATE_FIELD.findall(uri[0].value))
    args = func.args
    params = {arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs}
    if not fields & params:
        return None
    others = {arg.arg for arg in (args.vararg, args.kwarg) if arg is not None}
    return PyEntry(func, "fastmcp-resource", "decorator", frozenset((params | others) - fields))


def tool_entry_points(tree: ast.Module, imported: Mapping[str, str]) -> list[PyEntry]:
    """Every tool entry point in `tree`, once each, in `ast.walk` order.

    Args:
        tree: The parsed file.
        imported: What the names the file binds only by importing them stand
            for (`taint_analysis._import_names`). It is read only when the
            file has a registration call or a receiver to resolve, so a lazy
            mapping spares the files that have neither.

    Returns:
        One `PyEntry` per function: a decorated tool, a `call_tool` handler, a
        function a registration call hands over, or a class tool's method, in
        that order of precedence when more than one applies.
    """
    facts = _File(tree)
    if not facts.functions:
        return []
    receivers = facts.receivers(imported)
    by_call: dict[str, tuple[str, bool]] = {}
    for call in facts.calls:
        framework, given, first = _registration(call, receivers, imported)
        for value in given:
            if isinstance(value, ast.Name) and value.id not in by_call:
                by_call[value.id] = (framework, first)
    called: dict[int, PyEntry] = {}
    for name in sorted(by_call):
        framework, first = by_call[name]
        for func in facts.by_name.get(name, []):
            called[id(func)] = PyEntry(func, framework, "call", _excluded(func, framework, first=first))
    class_methods: dict[int, PyEntry] = {}
    if facts.names_tool_base:
        for func, framework in class_tool_methods(tree):
            class_methods[id(func)] = PyEntry(func, framework, "class-method", _excluded(func, framework))
    entries: list[PyEntry] = []
    for func in facts.functions:
        entry = _decorator_entry(func, receivers, imported)
        if entry is None and _is_call_tool_handler(func):
            entry = PyEntry(func, "mcp-lowlevel", "call_tool", frozenset())
        if entry is None:
            entry = called.get(id(func)) or class_methods.get(id(func))
        if entry is not None:
            entries.append(entry)
    return entries
