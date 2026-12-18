# Launch, sandbox and runtime checks

Most supply-chain rules judge a package a project declares, locks or installs. These four scanners judge what it launches, which sandbox it hands caller code to, which runtime it runs on, and which extensions an editor installed. Each reads files only; none starts anything.

`known_vulns_launch` matches the same feed's NVD records against software that is on neither registry, by what a project launches: an MCP config's `command`, `go run`, `docker run` or repository URL, and the image references in compose files, Kubernetes manifests and Dockerfiles, through reviewed launch rows taken from each project's own repository (AAK-KNOWN-VULN-002).

`mcp_codeexec_sandbox` looks at tools that run code a caller sends: FastMCP's Generative UI provider on a prefab-ui release whose Deno sandbox keeps read, write and network access (CVE-2026-120338, AAK-MCP-CODEEXEC-SANDBOX-001), and any Deno launch with an open permission whose script hands it caller code without revoking that permission (AAK-MCP-CODEEXEC-SANDBOX-002).

`runtime_advisories` reads the runtime a project runs on, which no dependency pin sees: Node.js, PHP and Python versions in Dockerfile `FROM` lines, version files, `engines.node`, managed `runtime:` keys and MCP launcher paths, plus Brotli and brotlicffi in lockfiles, against a bundled advisory file (PHP2Shell, CVE-2026-111497, Node.js's 11 Nov 2026 security release).

`malicious_extensions` checks the extensions a VS Code-based editor (Cursor, VS Code) installed in a home directory, a dev container or an image's `home/*/` (your own with `--include-user-config`) against the offline feed of published malware that `aak update` refreshes, by version or a tampered file's digest ([AAK-MALICIOUS-EXTENSION-001](rules/AAK-MALICIOUS-EXTENSION-001.md)).

Each rule's page, with its limitations and fixtures, is in the [rule index](rules/index.md).
