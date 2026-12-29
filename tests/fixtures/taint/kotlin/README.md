# Kotlin tool-handler fixtures

Read by `tests/test_jvm_taint.py`. Each line a fixture expects reported carries
a trailing comment: `expect: <rule>` for the data-flow arm (the `taint`
extra's Kotlin grammar), `fallback: <rule>` for the pattern arm that runs
without it. A `negative/` file marks no `expect:` line; its `fallback:` lines
are the pattern arm's known false positives.

The handler shapes follow the SDK's own documentation, checked on 2026-12-20:

| Directory | Shape | Source |
|---|---|---|
| `mcp-sdk/` | `server.addTool(...) { request -> ... }` in a file importing `io.modelcontextprotocol.kotlin`, reading `request.arguments` or `request.params.arguments` (and `it.arguments`) | MCP Kotlin SDK, [README.md](https://github.com/modelcontextprotocol/kotlin-sdk/blob/main/README.md), "Tools" |
| `langchain4j/` | Method annotated `@Tool` (`dev.langchain4j.agent.tool`) with `@P` parameters (`@ToolMemoryId` excluded) | LangChain4j, [tutorials/tools](https://docs.langchain4j.dev/tutorials/tools), "Tools (Function Calling)" |
