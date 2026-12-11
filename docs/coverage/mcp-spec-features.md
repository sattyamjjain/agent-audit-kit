# MCP specification features — AgentAuditKit coverage

> **Generated file — do not edit by hand.** Run `python scripts/gen_coverage.py` to regenerate; CI fails if it drifts (`scripts/gen_coverage.py --check`).

The features the MCP specification added in revisions 2025-11-25 and 2026-07-28 (and the Enterprise-Managed Authorization extension), each with the rules that read it. A **boundary** is a feature no scan of files can judge, with the reason; a **gap** is one no rule reads yet. The table is `SPEC_FEATURES` in `agent_audit_kit/output/coverage_map.py`, and `docs/coverage.json` carries it under `spec_features`. A rule marked held reports its findings but fails no build until its precision is published (`agent_audit_kit/rules/gating.py`). What AAK does not do at all is in the [out-of-scope register](./out-of-scope.md).

**15 features: 12 covered, 3 boundary, 0 gap.**

| Feature | Since | Status | Rules | Not read, or why not |
| --- | --- | --- | --- | --- |
| [Client ID Metadata Documents](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#client-id-metadata-documents) | 2025-11-25 | covered | `AAK-OAUTH-CIMD-001`, `AAK-OAUTH-CIMD-002`, `AAK-OAUTH-CIMD-003` |  |
| [Enterprise-Managed Authorization (ID-JAG)](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization) | 2026-07-28 (extension) | covered | `AAK-MCP-EMA-001`, `AAK-MCP-EMA-002` |  |
| [Per-request `_meta` clientInfo and serverInfo](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#_meta) | 2026-07-28 | covered | `AAK-MCP-META-001`, `AAK-MCP-META-002` |  |
| [`x-mcp-header` and `Mcp-Param-*` headers](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#custom-headers-from-tool-parameters) | 2026-07-28 | covered | `AAK-MCP-SCHEMA-002`, `AAK-MCP-PARAM-HEADER-AUTHZ-001` |  |
| [JSON Schema 2020-12 tool schemas: `$ref` resolution and composition bounds](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#ref-resolution) | 2026-07-28 | covered | `AAK-MCP-SCHEMA-001`, `AAK-MCP-SCHEMA-003`, `AAK-MCP-TOOL-SCHEMA-REF-FETCH-001` |  |
| [Cacheable results: `ttlMs` and `cacheScope`](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching) | 2026-07-28 | covered | `AAK-MCP-CACHE-SCOPE-001` |  |
| [Elicitation, form and URL mode](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation) | 2025-11-25 | covered | `AAK-MCP-ELICIT-001`, `AAK-MCP-ELICIT-002`, `AAK-MCP-ELICIT-003` |  |
| [Sampling `includeContext` `thisServer` and `allServers` (deprecated)](https://modelcontextprotocol.io/specification/2026-07-28/client/sampling) | 2026-07-28 | covered | `AAK-MCP-SAMPLING-CONTEXT-001` | `thisServer` is not reported. |
| [Icons](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#icons) | 2025-11-25 | covered | `AAK-MCP-ICON-001`, `AAK-MCP-ICON-002` |  |
| [Resource links](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#resource-links) | 2025-06-18 | covered | `AAK-MCP-RESLINK-001` |  |
| [`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) | 2026-07-28 | boundary: no scan of files can judge it | none | Every server must implement it; implementing it is interoperability, not a security property. |
| [`server/discover` `instructions`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) | 2026-07-28 | covered | `AAK-POISON-007` (held), `AAK-POISON-008` (held) |  |
| [`extensions` capability](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning#extension-negotiation) | 2026-07-28 | covered | `AAK-MCP-EXT-001` |  |
| [Client credentials keyed by issuer (SEP-2352)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#authorization-server-binding) | 2026-07-28 | boundary: no scan of files can judge it | none | Clients key stored credentials by the authorization server's issuer at run time, in their own credential stores. No client config format was found that keeps a static OAuth client secret for a remote server, the one place a scan of files could check the binding. |
| [`application_type` in Dynamic Client Registration (SEP-837)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#application-type-and-redirect-uri-constraints) | 2026-07-28 | boundary: no scan of files can judge it | none | It avoids OpenID Connect redirect-URI conflicts, an interoperability matter, and Dynamic Client Registration itself is deprecated. |
