# Install, launch, sandbox and runtime checks

## What an install leaves behind

These three scanners read what an install leaves behind, not only what the repository declares.

`startup_hooks` flags Python startup hooks (`.pth` lines that run code, `.start` entry points, `sitecustomize`) in site-packages, inside virtualenvs and [unpacked image root filesystems](scan-image-rootfs.md) included, Dockerfiles that add them, and npm install scripts in MCP projects.

`malicious_releases` checks declared, locked and installed versions and image digests, and installs from a git commit a source names as malicious, against an offline feed of published malware (OSV `MAL-` records for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and Swift), which `aak update` refreshes; scans stay offline ([AAK-MALICIOUS-RELEASE-001](rules/AAK-MALICIOUS-RELEASE-001.md)). An MCP config that launches a listed package with no version (`npx -y local-commander-agent`) is reported too, since it runs whatever release it is handed ([AAK-MALICIOUS-RELEASE-002](rules/AAK-MALICIOUS-RELEASE-002.md)), and `--include-user-config` also checks npx's and uvx's caches.

`known_vulns` checks the same locked, pinned and installed releases of PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and Swift packages ([files read](reference/supply-chain-files.md)) against OSV's advisories and NVD's CNA version records, kept by `aak update`, so a release with a published advisory is reported without a pin ([AAK-KNOWN-VULN-001](rules/AAK-KNOWN-VULN-001.md)). For the packages listed in `agent_audit_kit/data/repo_advisory_sources.json` it also reads the advisories their projects publish only on their own GitHub repositories, from the copy each release bundles (LiteLLM published 27 between 16 and 18 December 2026, none with a CVE id); each one drops out once OSV or NVD carries the same advisory. So is an MCP config that launches a package with an advisory without pinning a release (`npx -y @bytebase/dbhub`, [AAK-KNOWN-VULN-003](rules/AAK-KNOWN-VULN-003.md)), and, with `--include-user-config`, what npx and uvx cached.

## What a project launches and runs on

Most supply-chain rules judge a package a project declares, locks or installs. These four scanners judge what it launches, which sandbox it hands caller code to, which runtime it runs on, and which extensions an editor installed. Each reads files only; none starts anything.

`known_vulns_launch` matches the same feed's NVD records against software that is on neither registry, by what a project launches: an MCP config's `command`, `go run`, `docker run` or repository URL, and the image references in compose files, Kubernetes manifests and Dockerfiles, through reviewed launch rows taken from each project's own repository (AAK-KNOWN-VULN-002).

`mcp_codeexec_sandbox` looks at tools that run code a caller sends: FastMCP's Generative UI provider on a prefab-ui release whose Deno sandbox keeps read, write and network access (CVE-2026-120338, AAK-MCP-CODEEXEC-SANDBOX-001), and any Deno launch with an open permission whose script hands it caller code without revoking that permission (AAK-MCP-CODEEXEC-SANDBOX-002).

`runtime_advisories` reads the runtime a project runs on, which no dependency pin sees: Node.js, PHP and Python versions in Dockerfile `FROM` lines, version files, `engines.node`, managed `runtime:` keys and MCP launcher paths, plus Brotli and brotlicffi in lockfiles, against a bundled advisory file (PHP2Shell, CVE-2026-111497, Node.js's 11 Nov 2026 security release).

`malicious_extensions` checks the extensions a VS Code-based editor (Cursor, VS Code) installed in a home directory, a dev container or an image's `home/*/` (your own with `--include-user-config`) against the offline feed of published malware that `aak update` refreshes, by version or a tampered file's digest ([AAK-MALICIOUS-EXTENSION-001](rules/AAK-MALICIOUS-EXTENSION-001.md)).

Each rule's page, with its limitations and fixtures, is in the [rule index](rules/index.md).
