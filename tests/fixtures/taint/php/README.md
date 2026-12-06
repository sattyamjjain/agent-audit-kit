# PHP tool-handler fixtures

Read by `tests/test_ruby_php_swift_sinks.py`. Each line a fixture expects
reported carries a trailing comment: `expect: <rule>` for the data-flow arm
(the `taint` extra's PHP grammar), `fallback: <rule>` for the pattern arm
that runs without it. A `negative/` file marks no `expect:` line; its
`fallback:` lines are the pattern arm's known false positives.

The handler shapes follow each SDK's own documentation, checked on 2026-12-06:

| Directory | Shape | Source |
|---|---|---|
| `mcp-tool-attribute/` | a method with `#[McpTool]`, and an invokable class with it | MCP PHP SDK, [docs/servers/tools.md](https://github.com/modelcontextprotocol/php-sdk/blob/main/docs/servers/tools.md); php-mcp/server's attribute reference allows the class form |
| `add-tool-closure/` | `Server::builder()->addTool(handler: function (...) {...}, name: ...)` and `fn (...) => ...`; php-mcp/server's `->withTool(function (...) {...}, ...)` | MCP PHP SDK, [docs/servers/registration.md](https://github.com/modelcontextprotocol/php-sdk/blob/main/docs/servers/registration.md); php-mcp/server, [README.md](https://github.com/php-mcp/server/blob/main/README.md), "Manual registration" |
| `laravel-mcp/` | `class X extends Laravel\Mcp\Server\Tool` with `handle(Request $request)` | Laravel MCP, [README](https://github.com/laravel/mcp), the `mcp-tool.stub` example |

Parameters typed `RequestContext`, `ClientGateway`, `SessionInterface` or
`MessageFactory` are injected by the SDK (its `InjectableParameters`), so they
are never sources; in Laravel MCP only the `Request` parameter is.
