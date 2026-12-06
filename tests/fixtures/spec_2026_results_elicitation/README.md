# MCP 2025-11-25 and 2026-07-28 result, elicitation, link, icon and sampling fixtures

`vulnerable/<rule>/` holds minimal Python and TypeScript projects each rule reports
and `negative/<rule>/` the same code fixed; `tests/test_mcp_server_results.py`,
`tests/test_mcp_client_handlers.py` and `tests/test_mcp_sampling_capability.py` scan
them. What each rule provably misses is under `tests/fixtures/limitations/<rule>/`.

Every field and rule below was read from the MCP specification pages of revisions
2025-11-25 and 2026-07-28 (`https://modelcontextprotocol.io/specification/<revision>/<page>`)
on 2026-12-06. The SDK shapes were read the same day from the Python SDK
(`modelcontextprotocol/python-sdk`, `MCPServer`, `ctx.elicit`, `ctx.elicit_url`,
`elicitation_callback`, `CacheHint`, `cache_hints`, `get_access_token`) and the
TypeScript SDK (`modelcontextprotocol/typescript-sdk`: `registerResource` with
`cacheHint`, `McpServer` `cacheHints`, `ctx.http?.authInfo`, `ctx.mcpReq.elicitInput`,
`inputRequired.elicitUrl`, `ctx.mcpReq.requestSampling`, `client.setRequestHandler`
with `'elicitation/create'`, and the 1.x `ElicitRequestSchema` and
`server.server.elicitInput`).

| Rule | What is read | Where the specification says it |
|---|---|---|
| AAK-MCP-CACHE-SCOPE-001 | `cacheScope` / `cache_scope` / `CacheHint(scope=...)` on the results of `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list` and `resources/read`, and the server-wide hints | 2026-07-28 `server/utilities/caching`: "Cacheable Results", "Cache Scope Field" (`"public"`: "does not contain user-specific data. Any client, shared gateway, or caching proxy MAY store and serve the cached response to any user"), "Choosing a Cache Scope" (`"private"` for `resources/read` results that depend on the authenticated user and for filtered lists) and "Security Considerations" (a public result "may be shared between callers even if the Result is coming from an authenticated endpoint"; servers "MUST NOT rely on `cacheScope` alone"). Introduced in 2026-07-28 (SEP-2549, changelog minor change 5); 2025-11-25 has no cache fields. |
| AAK-MCP-ELICIT-001 | `requestedSchema` property names and formats of a form-mode `elicitation/create` | `client/elicitation`, both revisions: "User Interaction Model" ("Servers MUST NOT use form mode elicitation to request sensitive information such as passwords, API keys, access tokens, or payment credentials"; "MUST use URL mode" for them) and "Security Considerations", "Form Mode Security" item 1. |
| AAK-MCP-ELICIT-002 | the `url` of a URL-mode `elicitation/create` | `client/elicitation`, both revisions: "Security Considerations", "Safe URL Handling", server items 1 ("MUST NOT include sensitive information about the end-user, including credentials"), 2 ("MUST NOT provide a URL which is pre-authenticated") and 4 ("SHOULD use HTTPS URLs for non-development environments"). 2026-07-28 drops `elicitationId` from URL-mode requests (changelog minor change 11); the TypeScript 1.x `elicitInput` still sends it. |
| AAK-MCP-ELICIT-003 | what a client's elicitation handler does with `params.url` before it asks the user | `client/elicitation`, both revisions: "Safe URL Handling", client items 1 ("MUST NOT automatically pre-fetch the URL or any of its metadata"), 2 ("MUST NOT open the URL without explicit consent from the user") and 3 ("MUST show the full URL to the user"); "User Interaction Model" (clients MUST "gather user consent before navigation"). |
| AAK-MCP-RESLINK-001 | the `uri` of a `resource_link` content item, and what the client fetches or reads with it | `server/tools`, both revisions: "Resource Links" (the tool returns "a URI that can be subscribed to or fetched by the client"); `server/resources`: "Reading Resources" (an `https://` resource may be fetched directly), "Common URI Schemes" and "Security Considerations" item 1 ("Servers MUST validate all resource URIs"), which a client that fetches the URI itself skips. |
| AAK-MCP-ICON-002 | an icon's `src` written into HTML, or fetched with credentials | `basic/index`, both revisions: "General fields", `icons`, "Security considerations" ("Treat icon metadata and icon bytes as untrusted inputs"; "Fetch icons without credentials. Do not send cookies, `Authorization` headers, or client credentials"; the payload "MAY contain executable content (e.g., SVG with embedded JavaScript)"). |
| AAK-MCP-SAMPLING-CONTEXT-001 | `includeContext` `"allServers"` on `sampling/createMessage` | 2025-11-25 `client/sampling`: "Capabilities" note ("`thisServer` and `allServers` are soft-deprecated. Servers SHOULD avoid using these values"). 2026-07-28 `client/sampling`: "Capabilities" note (deprecated, SEP-2596) and "Data Types", "Context Inclusion" (`"allServers"`: "Include context from all connected MCP servers"); changelog "Deprecated" item 3 ("Omit the field or use `none`"). |
