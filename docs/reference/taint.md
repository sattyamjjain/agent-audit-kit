# Taint analysis sources

AAK-TAINT-001 to -006 report a tool's input reaching a dangerous call: a shell
command, `eval`, a file path, an HTTP request, a SQL query or a deserializer.
This page lists where that input comes from, the tool entry points each language
arm reads. A function that is not one of them is not analysed, however its
parameters are used.

## Python

A Python function is a tool when the file registers it as one. The table lists
every shape read, and the parameters each framework fills in itself, which are
not the caller's input.

| Framework | Registration | Not the caller's input |
|---|---|---|
| Any | `@tool`, `@mcp.tool`, `@server.tool`, `@langchain.tools.tool`, `@crewai.tool`, `@autogen.tool` | none, unless the receiver is a FastMCP server (`mcp = FastMCP(...)`) or `tool` is LangChain's: that row's parameters then |
| MCP SDK (low level) | `@<server>.call_tool()` handler | none |
| FastMCP (`mcp.server.fastmcp`, `fastmcp`) | `@<x>.tool`, `@<x>.tool(...)`; `<x>.add_tool(f)`, `<x>.tool(f)`, `<x>.tool()(f)`; `Tool.from_function(f)` | a parameter annotated `Context` |
| FastMCP resources | `@<x>.resource("notes://{name}")`: the parameters the URI names | every other parameter |
| OpenAI Agents | `@function_tool`, `@function_tool(...)`, `function_tool(f)` | a parameter annotated `RunContextWrapper` or `ToolContext` |
| Pydantic AI | `@<a>.tool`, `@<a>.tool_plain`; `Tool(f)`, `Tool(function=f)`; `Agent(tools=[f])` | the first parameter of `@<a>.tool` (or of `Tool(f, takes_ctx=True)`), and any `RunContext` |
| Google ADK | `FunctionTool(f)`, `FunctionTool(func=f)`; `Agent(tools=[f])`, `LlmAgent(tools=[f])` | `tool_context` and `input_stream` by name, and a parameter annotated `ToolContext` or `Context` |
| LlamaIndex | `FunctionTool.from_defaults(f)`, `fn=f`, `async_fn=f` | a parameter annotated `Context` |
| DSPy | `Tool(f)`, `Tool(func=f)`; `ReAct(signature, tools=[f])` | none |
| LangChain and LangGraph | `StructuredTool.from_function(f)`, `Tool.from_function(f)`, `Tool(name, f)`, `Tool(func=f)`; the `_run`, `_arun`, `run` and `arun` of a class on a `BaseTool` or `StructuredTool` base | `InjectedState`, `InjectedStore`, `InjectedToolCallId`, `InjectedToolArg` (bare or in `Annotated`), `RunnableConfig` |
| smolagents | the `forward` of a class on a `Tool` or `PipelineTool` base, when the file imports smolagents or the class sets `inputs` and `output_type` | `self` |

A framework object is known by what the file imports it as. `<x>` is a FastMCP
server and `<a>` a Pydantic AI agent only when every binding of that name in
the file, in any scope, is a call of the server or agent class the file imports
from that framework (`app = FastMCP("x")`), or a parameter annotated with it
(`def register(app: FastMCP)`). A name bound any other way as well, rebound to
something else, unpacked, bound by `:=`, or a class imported two ways (a
`try` / `except ImportError` fallback) is not resolved, and its tools are not
analysed. The calls in the table are read the same way: `Tool(f)` counts only
when `Tool` comes from DSPy, LangChain, Pydantic AI or FastMCP.

The function handed over must be named and defined in the same file, outside
a class body. A tool registered from another module, through an attribute
(`tools=[helpers.search]`) or as a lambda is not analysed.

Inside an entry point, the caller's input is a parameter, an item read from
one (`arguments["cmd"]`, `arguments.get("cmd")`), or a local holding one at
most two assignments away (`cmd = command`, then `os.system(cmd)`). Locals are
followed for AAK-TAINT-001, -003, -004 and -006; AAK-TAINT-002 and -005 report
only a parameter or an item read from one, as their measurement on public
servers left them.

AAK-TAINT-007 (no type hints) and AAK-TAINT-008 (three or more sink
categories) describe one decorated tool, so they read only the decorator rows
above: not a call-form registration, a class tool's method, a resource
template or a `call_tool` dispatcher. A parameter the framework fills in does
not count towards AAK-TAINT-007 either way.

Each rule's full limitation text is on its page; the
[per-rule index](../rules/index.md) links them all.

## TypeScript and JavaScript

With the `taint` extra installed (the Docker image and the GitHub Action install
it), a tree-sitter engine traces data flow from the tool handlers of nine
frameworks; [Tool-handler data flow](../taint.md) lists the entry
points it reads and how far it follows an argument. Without the extra, these
rules fall back to pattern matches on the sink's own line, and each finding says
which of the two ran. An AAK-TAINT-001 pattern finding is HIGH, not the rule's
CRITICAL: it cannot show that a tool's input reaches the call.

## Java, Kotlin and C#

With the same extra, the engine reads Java and Kotlin tool handlers (Spring AI
and LangChain4j `@Tool` methods, `@McpTool` methods, the MCP Java and Kotlin
SDKs' handler lambdas) and C# ones (`[McpServerTool]` methods,
`WithCallToolHandler`, Semantic Kernel `[KernelFunction]` methods), under rule
ids of their own: AAK-TAINT-JVM-*, AAK-SPRING-AI-FILTER-EXPR-001 and
AAK-TAINT-CSHARP-*. [Tool-handler data flow](../taint.md#java-and-kotlin) lists
the entry points, the parameters each framework injects, and the sinks. Without
the extra, a pattern arm reads the same handlers and says so in each finding.

## Go

With the same extra, the engine reads Go tool handlers registered through
mcp-go (`s.AddTool`, typed handlers through `mcp.NewTypedToolHandler`) or the
MCP Go SDK (`mcp.AddTool`, `server.AddTool`), under rule ids of their own:
AAK-TAINT-GO-*. [Tool-handler data flow](../taint.md#go) lists what each SDK
hands a handler that counts as the caller's input. Go has no pattern arm: without
the extra no Go handler is analysed, and the scan says so.
## Ruby, PHP and Swift

With the same extra, the engine reads Ruby tool handlers (MCP Ruby SDK
`MCP::Tool` classes and define blocks, fast-mcp tool classes) and PHP ones
(`#[McpTool]` methods, `addTool` and `withTool` closures, Laravel MCP
`Tool::handle`), under AAK-TAINT-RUBY-* and AAK-TAINT-PHP-*. Swift tool handlers
(`withMethodHandler(CallTool.self)`) are read by patterns alone, under
AAK-TAINT-SWIFT-*: no Swift grammar loads on Python 3.9. [Tool-handler data
flow](../taint.md#ruby) lists the entry points and the sinks.

## Rust

With the same extra, the engine reads rmcp tool handlers (a `#[tool]` method's
`Parameters`, and `request.arguments` in a `ServerHandler`'s `call_tool`) under
AAK-TAINT-001, -003, -004 and -005; [Tool-handler data flow](../taint.md#rust)
lists them. A file it does not decide, and every file without the extra, is
pattern-matched on the sink's own line, and each finding says which ran.
