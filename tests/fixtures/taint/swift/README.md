# Swift tool-handler fixtures

Read by `tests/test_ruby_php_swift_sinks.py`. Swift has no data-flow arm (no
Swift grammar loads in the py-tree-sitter release Python 3.9 gets), so the
pattern arm is the only one, and each line it should report carries a trailing
`expect: <rule>` comment. A `negative/` file marks none.

The handler shape follows the MCP Swift SDK's own documentation, checked on
2026-12-06:

| Directory | Shape | Source |
|---|---|---|
| `call-tool-handler/` | `server.withMethodHandler(CallTool.self) { params in ... }`, with `params.arguments?["name"]?.stringValue`; and the `handler:` label form | MCP Swift SDK, [README.md](https://github.com/modelcontextprotocol/swift-sdk/blob/main/README.md), "Server Usage", "Tools" |

`params.name` is the tool's name, not an argument, so it is never a source.
