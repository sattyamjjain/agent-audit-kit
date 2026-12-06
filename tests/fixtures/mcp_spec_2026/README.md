# MCP 2025-11-25 and 2026-07-28 authorization and identity fixtures

`<rule>/vulnerable/` holds minimal Python, TypeScript and config projects each rule
reports, and `<rule>/negative/` the same code fixed; `tests/test_mcp_auth_2026.py` and
`tests/test_mcp_meta_trust.py` scan them. What each rule provably misses is under
`tests/fixtures/limitations/<rule>/`.

Every field and rule below was read from the MCP specification pages of revision
2026-07-28 (`https://modelcontextprotocol.io/specification/2026-07-28/<page>`), its
changelog, and the Enterprise-Managed Authorization extension page
(`https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization`), on
2026-12-07. The changelog renames none of the names these rules read:
`client_id_metadata_document_supported`, `io.modelcontextprotocol/clientInfo`,
`io.modelcontextprotocol/serverInfo`, `x-mcp-header` and `Mcp-Param-{Name}`,
`urn:ietf:params:oauth:token-type:id-jag` and the jwt-bearer grant.

| Rule | What is read | Where the specification says it |
|---|---|---|
| AAK-OAUTH-CIMD-001 | an authorization server's fetch of the request's `client_id` | `basic/authorization/security-considerations`, "Client ID Metadata Document Security", "Authorization Server Abuse Protection" (authorization servers fetching metadata documents "SHOULD consider Server-Side Request Forgery (SSRF) risks"). Client ID Metadata Documents were added in 2025-11-25 (SEP-991); 2026-07-28 deprecates Dynamic Client Registration in their favour. |
| AAK-OAUTH-CIMD-002 | what the server checks in the fetched document | `basic/authorization/client-registration`, "Client ID Metadata Documents", "Implementation Requirements": authorization servers "MUST validate that the fetched document's `client_id` matches the URL exactly" and "MUST validate redirect URIs presented in an authorization request against those in the metadata document". |
| AAK-OAUTH-CIMD-003 | a committed metadata document's `client_id` and `redirect_uris` | the same section: the `client_id` URL "MUST use the "https" scheme and contain a path component"; `basic/authorization/security-considerations`, "Communication Security": "All redirect URIs MUST be either `localhost` or use HTTPS". The specification's own example document lists `http://127.0.0.1:3000/callback` and `http://localhost:3000/callback`. |
| AAK-MCP-EMA-001 | how the jwt-bearer grant's ID-JAG is decoded | the extension page, "Implementation guide", "For MCP Authorization Servers", item 1: "Validate ID-JAGs issued by the enterprise IdP. This typically means validating JWT signatures against the IdP's JWKS endpoint and checking the token's audience, issuer, and expiration." |
| AAK-MCP-EMA-002 | the client's token exchange for an ID-JAG | the extension page, "For MCP clients", item 3: a Token Exchange with `requested_token_type` `urn:ietf:params:oauth:token-type:id-jag` and `audience`, "the issuer identifier of the MCP Authorization Server". |
| AAK-MCP-META-001 | decisions on `io.modelcontextprotocol/clientInfo` (and the legacy `initialize` `clientInfo`) | `basic/index`, "General fields", `_meta`, "Per-response protocol fields" note: `clientInfo` and `serverInfo` "are self-reported by the sender and are not verified by the protocol ... Implementations SHOULD NOT use them to change the behavior of the client or server, and SHOULD NOT rely on them for security decisions"; reserved keys: "implementations MUST NOT make assumptions about values at these keys". Changelog major change 2 (SEP-2575). |
| AAK-MCP-META-002 | decisions on `io.modelcontextprotocol/serverInfo` (and the legacy `initialize` result's `serverInfo`) | the same note. |
| AAK-MCP-PARAM-HEADER-AUTHZ-001 | routing and access decisions on `Mcp-Param-*` headers | `basic/transports/streamable-http`, "Custom Headers from Tool Parameters" (the header mirrors a tool argument; the header name is `Mcp-Param-{name}`), "Server Validation" (header and body must match, so components relying on different sources of truth cannot disagree) and its note: "Intermediaries that enforce policy based on mirrored headers (e.g., routing or rate-limiting by tenant) ... SHOULD reject the request rather than trusting unvalidated header values". Changelog minor change 4 (SEP-2243). |

The issuer-keyed credentials rule the design names (AAK-MCP-ISSUER-BIND-001,
`basic/authorization/client-registration`, "Authorization Server Binding", SEP-2352) is
not built: no client config format was found that stores a static OAuth client secret
for a remote server. `docs/coverage/mcp-spec-features.md` records it as a boundary.
