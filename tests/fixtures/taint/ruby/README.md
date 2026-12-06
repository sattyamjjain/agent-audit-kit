# Ruby tool-handler fixtures

Read by `tests/test_ruby_php_swift_sinks.py`. Each line a fixture expects
reported carries a trailing comment: `expect: <rule>` for the data-flow arm
(the `taint` extra's Ruby grammar), `fallback: <rule>` for the pattern arm
that runs without it. A `negative/` file marks no `expect:` line; its
`fallback:` lines are the pattern arm's known false positives.

The handler shapes follow each SDK's own documentation, checked on 2026-12-06:

| Directory | Shape | Source |
|---|---|---|
| `mcp-tool-class/` | `class X < MCP::Tool` with `def self.call(arg:, server_context:)` | MCP Ruby SDK, [docs/_server/tools.md](https://github.com/modelcontextprotocol/ruby-sdk/blob/main/docs/_server/tools.md), "Define a tool by subclassing MCP::Tool" |
| `mcp-tool-define/` | `MCP::Tool.define(...) do \|args, server_context:\|` and `server.define_tool(...) do \|args, server_context:\|` | the same page, "Define a tool with MCP::Tool.define" and "Register a tool with MCP::Server#define_tool" |
| `fast-mcp/` | `class X < FastMcp::Tool` (or `ActionTool::Base`, `ApplicationTool`) with `def call(arg:)` | fast-mcp, [README.md](https://github.com/yjacquin/fast-mcp/blob/main/README.md), "Rails-friendly class naming conventions" |

`server_context:` is filled in by the SDK, so it is never a source.
