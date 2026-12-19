# Java tool-handler fixtures

Read by `tests/test_jvm_taint.py`. Each line a fixture expects reported carries
a trailing comment: `expect: <rule>` for the data-flow arm (the `taint`
extra's Java grammar), `fallback: <rule>` for the pattern arm that runs
without it. A `negative/` file marks no `expect:` line; its `fallback:` lines
are the pattern arm's known false positives.

The handler shapes follow each SDK's own documentation, checked on 2026-12-20:

| Directory | Shape | Source |
|---|---|---|
| `spring-ai-tool/` | Method annotated `@Tool` (`org.springframework.ai.tool.annotation`) with tool parameters (`ToolContext` excluded) | Spring AI, [tools/defining.html](https://docs.spring.io/spring-ai/reference/tools/defining.html), "Declarative: `@Tool`" |
| `spring-ai-mcptool/` | Method annotated `@McpTool` with `@McpToolParam` or `CallToolRequest.arguments()` (`McpSyncRequestContext` / `McpAsyncRequestContext` / `McpMeta` / `McpTransportContext` / `@McpProgressToken` excluded) | Spring AI, [mcp-annotations-server.html](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-annotations-server.html), "@McpTool" |
| `spring-ai-filter/` | `@Tool` method passing parameters into `SearchRequest.Builder.filterExpression(...)`, `FilterExpressionTextParser`, or `FilterExpressionBuilder` | Spring AI, [rag/vector-store/filters.html](https://docs.spring.io/spring-ai/reference/rag/vector-store/filters.html), "Metadata Filters" |
| `langchain4j/` | Method annotated `@Tool` (`dev.langchain4j.agent.tool`) with `@P` parameters (`@ToolMemoryId` excluded) | LangChain4j, [tutorials/tools](https://docs.langchain4j.dev/tutorials/tools), "Tools (Function Calling)" |
| `mcp-sdk-spec/` | `SyncToolSpecification` / `AsyncToolSpecification` `.callHandler((exchange, request) -> ...)` (`request.arguments()`) and the two-argument constructor `(exchange, arguments) -> ...` | MCP Java SDK, [server/](https://java.sdk.modelcontextprotocol.io/latest/server/), "MCP Server" |

Framework-injected parameters (`ToolContext`, `McpSyncServerExchange`,
`McpAsyncServerExchange`, `McpSyncRequestContext`, `McpAsyncRequestContext`,
`McpTransportContext`, `McpMeta`, `ServerSession`, `@McpProgressToken`,
`@ToolMemoryId`) are never sources.
