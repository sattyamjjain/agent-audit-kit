<h1 align="center">AgentAuditKit</h1>

<p align="center"><strong>The missing <code>npm audit</code> for AI agents.</strong></p>

<p align="center">Maintained by <a href="https://www.sattyamjjain.in">Sattyam Jain</a></p>

<p align="center">
  <a href="https://github.com/sattyamjjain/agent-audit-kit/actions/workflows/ci.yml"><img src="https://github.com/sattyamjjain/agent-audit-kit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/agent-audit-kit/"><img src="https://img.shields.io/pypi/v/agent-audit-kit.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.9+-blue.svg" alt="Python 3.9+"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="#what-it-finds"><img src="https://img.shields.io/badge/rules-650-blue.svg" alt="Rules: 650"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sattyamjjain/agent-audit-kit"><img src="https://api.scorecard.dev/projects/github.com/sattyamjjain/agent-audit-kit/badge" alt="OpenSSF Scorecard"></a>
  <a href="#what-it-finds"><img src="https://img.shields.io/badge/rules-650-blue.svg" alt="Rules: 650"></a>
  <a href="https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/#how-to-cite-this-report"><img src="https://img.shields.io/badge/cite-State_of_MCP_Security_2026_v1.6-informational.svg" alt="Cite the State of MCP Security 2026 report, version 1.6"></a>
  <a href="#what-it-finds"><img src="https://img.shields.io/badge/rules-650-blue.svg" alt="Rules: 650"></a>
  <a href="https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/#how-to-cite-this-report"><img src="https://img.shields.io/badge/cite-State_of_MCP_Security_2026_v1.7-informational.svg" alt="Cite the State of MCP Security 2026 report, version 1.7"></a>
  <!-- fp-badge --><a href="https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md"><img src="https://img.shields.io/badge/benign--slice%20536%20MCP%20configs-1%20HIGH%2FCRIT%20finding%2C%200%20false-brightgreen.svg" alt="Benign-slice false-positive measurement: 536 MCP configs scanned, 0 of 1 HIGH/CRITICAL findings were false positives (0.0%)"></a><!-- /fp-badge -->
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/docs/assets/demo.gif" alt="Terminal demo: aak --version, then aak scan . reports a CRITICAL AAK-MCP-008 finding, an MCP server whose headersHelper runs a shell command, then aak score . gives 5 out of 100, grade F" width="800"/>
</p>

Static security scanner for MCP-connected AI agent pipelines. It finds
misconfigurations, hardcoded secrets, tool poisoning, rug pulls, trust-boundary
violations and tainted data flows across **18 agent platforms** — and emits the
compliance evidence an auditor asks for afterwards.

It runs fully offline on Linux, macOS and Windows. No account, no telemetry, no
model in the loop.

## Quick start

```bash
uvx agent-audit-kit scan .
pipx install agent-audit-kit
pip install agent-audit-kit
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:0.6.39 scan /project
```

`uvx` runs it once; `pipx` or `pip` installs it, with `aak` as a shorthand.
`aak rule show <ID>` explains a finding offline, and
[suppressions](https://sattyamjjain.github.io/agent-audit-kit/docs/how-to/suppress-and-baseline/)
accept one.

A CRITICAL finding fails the scan; `--fail-on none` only reports.

As a pre-commit hook:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/sattyamjjain/agent-audit-kit
    rev: v0.6.39
    hooks:
      - id: agent-audit-kit
```

The hook runs when a commit changes an agent config, instruction file, manifest,
lockfile, workflow or Dockerfile, and fails the commit on a HIGH or CRITICAL
finding. For an MCP server, whose source files carry the taint and sink rules, use
`agent-audit-kit-all` instead: it runs on every commit. Releases up to 0.6.39
published a hook that selected no file and never ran, so if your config pins one of
them, run `pre-commit autoupdate`.

In CI:

```yaml
# .github/workflows/agent-security.yml (job needs permissions: security-events: write)
- uses: sattyamjjain/agent-audit-kit@v0.6.39
  id: scan
  with:
    severity: medium
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

The action writes SARIF and never uploads it; the second step puts the findings
in the GitHub Security tab. Its `update-feeds` input (default `'true'`) runs
`agent-audit-kit update --nvd-days 0` in the container first, so the scan checks
releases against the malware and advisories OSV published that day rather than
the copies bundled with the release; set it to `'false'` for an offline scan. Full
[GitHub Action reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/github-action.md) ·
[CLI reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cli.md) ·
[pre-commit hook](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/ci-cd.md).

`fail-on` (and `--ci`) doesn't count the instruction-file rules `AAK-AGENT-001`,
`-003` and `-006` yet: they report at their severities but don't fail a build
until their precision is published in
[RESULTS.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md).

## What it finds

<!-- rule-count:total -->650<!-- /rule-count --> rules across 14 security categories:

| Category | Rules | What it detects |
|----------|:-----:|-----------------|
| **MCP Configuration** | <!-- category-count:MCP_CONFIG -->72<!-- /category-count --> | Missing auth, wildcard CORS, `0.0.0.0` binds, SSRF, OAuth 2.1 and RFC 9728 gaps, auth middleware that checks only `/api/` while other routes stay open, a Docker MCP Gateway below 0.43.1, published beyond loopback or given the Docker socket |
| **Supply Chain** | <!-- category-count:SUPPLY_CHAIN -->355<!-- /category-count --> | Unpinned packages, container images with no digest, typosquats, install scripts, and verified CVE version pins |
| **Tool Poisoning** | <!-- category-count:TOOL_POISONING -->34<!-- /category-count --> | Invisible Unicode, prompt injection in tool and parameter descriptions, rug pulls |
| **Secret Exposure** | <!-- category-count:SECRET_EXPOSURE -->22<!-- /category-count --> | Provider keys, tokens in configs and env files, credentials in logs |
| **Agent Config** | <!-- category-count:AGENT_CONFIG -->22<!-- /category-count --> | Permission escalation, auto-approve, headless trust in CI, an instruction file that launches `claude` with permission checks off |
| **A2A Protocol** | <!-- category-count:A2A_PROTOCOL -->20<!-- /category-count --> | Missing mutual auth, unbounded delegation, transitive trust |
| **Hook Injection** | <!-- category-count:HOOK_INJECTION -->18<!-- /category-count --> | Hook RCE, exfiltration through lifecycle hooks, a PreToolUse hook whose script is missing (open when the program exits 1 or 127, blocking every call when it exits 2) |
| **Taint Analysis** | <!-- category-count:TAINT_ANALYSIS -->18<!-- /category-count --> | `@tool` parameters reaching shell, SQL, filesystem and network sinks, a request header that picks the class the server imports (across files), request credentials that log into the database, a server's tool-schema `$ref` the client fetches |
| **Transport Security** | <!-- category-count:TRANSPORT_SECURITY -->27<!-- /category-count --> | Cleartext transports, DNS rebinding, session and body-size limits, a localhost-only gate decided by the `Host` header instead of the socket peer |
| **Legal Compliance** | <!-- category-count:LEGAL_COMPLIANCE -->19<!-- /category-count --> | Copyleft licences, PII surface, and regional AI duties |
| **Trust Boundaries** | <!-- category-count:TRUST_BOUNDARY -->31<!-- /category-count --> | Project-scoped trust, untrusted workspace escalation, a bare `Bash` or `mcp__server` allow, a settings `env` that turns a hook or guard off, an allow that runs `rm`, `kubectl delete` or `git push --force` with any arguments, a model provider re-pointed in `.claude/settings.json` or Codex's `config.toml`, `permissions.ask` as the only control while bypass mode stays available, a pg_hba.conf `trust`, `peer` or `ident` line |
| **MCP Server Card** | <!-- category-count:MCP_SERVER_CARD -->4<!-- /category-count --> | Static audit of SEP-1649 server cards |
| **Composition** | <!-- category-count:COMPOSITION -->3<!-- /category-count --> | Risk that exists only between components, not in any one of them |
| **Agentic Skills** | <!-- category-count:AGENTIC_SKILL -->5<!-- /category-count --> | OWASP Agentic Skills Top 10 surface in skill bundles |

The scanners that read an MCP server config at the project root read it at each of these
paths (`discovery.MCP_SERVER_CONFIGS`): <!-- mcp-config-locations -->`.mcp.json`, `claude_desktop_config.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `.github/mcp.json`, `.windsurf/mcp.json`, `.amazonq/mcp.json`,
`.gemini/settings.json`, `.continue/config.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`, `.junie/mcp/mcp.json`,
`.factory/mcp.json` and `mcp.json`<!-- /mcp-config-locations -->, and each other client's config in its own
dialect ([client table](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/clients.md)).

Every finding carries severity, evidence, a file and line, and remediation.
Full detail per rule is on its page in the [rule reference](https://sattyamjjain.github.io/agent-audit-kit/docs/rules/).

## Why not a hosted scanner

- **Offline and deterministic.** Your code and secrets never leave the machine,
  and the same input always yields the same findings — measured at
  [20/20 identical runs, 0% variance](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md).
  A scanner with an LLM in the loop cannot promise that, which is what makes CI
  diffs and audit re-runs stable here.
- **Auditor-ready evidence, not just findings.** SARIF plus PDF evidence packs
  mapped to 14 frameworks, a CycloneDX/SPDX SBOM, and an OpenVEX document that
  joins to it on purl.
- **Pin and verify.** `pin` fingerprints a tool surface at approval; `verify`
  re-checks it afterwards. That is the only thing that catches a server which
  behaves until it does not — see the
  [Deadbugz case study](https://github.com/sattyamjjain/agent-audit-kit/blob/main/examples/case-studies/deadbugz-delayed-metadata/README.md).

The hand-adjudicated
[benign-slice false-positive rate](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md)
covers MCP server configs only. Instruction files (`CLAUDE.md`, `AGENTS.md` and
the like) are not in the slice, and an outside report on 930 repositories
([#771](https://github.com/sattyamjjain/agent-audit-kit/issues/771)) is what
exposed `AAK-AGENT-002` on them, fixed in
[v0.6.8](https://github.com/sattyamjjain/agent-audit-kit/releases/tag/v0.6.8).
Instruction files now have
[their own benign slice](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/instruction_files/RESULTS.md),
built from that report's corpus; it is pending adjudication, so it has no rate yet.

## What we measured

From the [State of MCP Security 2026](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/)
report ([how to cite](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/#how-to-cite-this-report);
[census summary](https://www.sattyamjjain.in/research/state-of-mcp-security-2026)):

- <!-- report:corpus -->2,303<!-- /report --> distinct public MCP configs scanned.
- <!-- report:noauth-pct -->50.6<!-- /report -->% (<!-- report:noauth-n -->1,166<!-- /report -->) declare a remote server with **no authentication**.
- <!-- report:rfc9728-n -->0<!-- /report --> reference RFC 9728 Protected-Resource-Metadata discovery in the config.
- <!-- report:inline-auth-pct -->25.7<!-- /report -->% (<!-- report:inline-auth-n -->424<!-- /report -->/<!-- report:inline-auth-d -->1,648<!-- /report -->) of remote configs carry a credential field, such as an `Authorization` header, in the config itself. The scan reads the field, not its value, so a literal and an env-var reference count alike.

These regenerate from `results.json` and are asserted in CI, so they cannot
drift from the report.

Coverage: [Identity Briefing interviewed Sattyam](https://www.identitybriefing.com/p/ai-agent-security-mcp-permissions-testing) about the <!-- report:corpus -->2,303<!-- /report -->-config census and the live authentication probe (Danny Perry, November 2026).

## Compliance evidence

PDF and text evidence packs mapped to 14 frameworks, including two already in
force that most scanners do not carry: **EU AI Act Article 50** (transparency,
since 2026-08-02) and **Colorado SB 26-189 ADMT** (effective 2027-01-01).

```bash
pip install 'agent-audit-kit[pdf]'   # reportlab, for the PDF
agent-audit-kit report . --framework eu-ai-act --format pdf
agent-audit-kit sbom . --format cyclonedx -o sbom.cdx.json
agent-audit-kit vex  . -o vex.openvex.json
```

Every control row cites a real clause, and a row the scanner cannot evidence
says so instead of printing a tick. Full list of the <!-- rule-count:total -->650<!-- /rule-count -->
rules mapped to 14 frameworks: [compliance reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/owasp-mapping.md).

### OWASP Agentic Top 10 coverage

Against the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
(Version 2026, December 2025), with OWASP's own titles. A rule is counted when
it detects the risk, or the absence of a control the entry prescribes for it.
A count is not a detection claim. Detection names each part of an entry:
`static` (a default scan judges it), `gap` (no rule yet), `opt-in` (needs a
flag or command) or `dynamic` (needs a running system, so out of scope).

<!-- owasp-coverage:start -->
| ASI | Title | # rules | Detection |
| --- | --- | --- | --- |
| **ASI01** | Agent Goal Hijack | 20 | static, dynamic |
| **ASI02** | Tool Misuse and Exploitation | 182 | static, opt-in, dynamic |
| **ASI03** | Identity and Privilege Abuse | 204 | static, opt-in, dynamic |
| **ASI04** | Agentic Supply Chain Vulnerabilities | 384 | static, opt-in, dynamic |
| **ASI05** | Unexpected Code Execution (RCE) | 152 | static, opt-in, dynamic |
| **ASI06** | Memory & Context Poisoning | 8 | static, gap, dynamic |
| **ASI07** | Insecure Inter-Agent Communication | 42 | static, opt-in, dynamic |
| **ASI08** | Cascading Failures | 16 | static, dynamic |
| **ASI09** | Human-Agent Trust Exploitation | 19 | static, dynamic |
| **ASI10** | Rogue Agents | 5 | static, dynamic |
<!-- owasp-coverage:end -->

Per-entry rule lists, generated from the registry:
[Agentic Top 10](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/owasp-agentic-top10.md) ·
[MCP Top 10 (v0.1, 2025 edition)](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/owasp-mcp-top10.md) ·
[Agentic Skills Top 10](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/owasp-agentic-skills-top10.md).
Rules also map to [MITRE ATLAS](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/mitre-atlas.md),
the [OWASP LLM Top 10 2025](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/owasp-llm-top10-2025.md),
[CoSAI's MCP threats](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/cosai-mcp-threats.md),
[NIST AI 600-1](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/nist-ai-600-1.md)
and [CSA MAESTRO](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/csa-maestro.md),
mostly derived rather than reviewed; each page says which.
Each page labels every part of every entry, and
[what AAK does not do](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/out-of-scope.md)
lists the boundary. The rule-by-rule NSA MCP CSI and OWASP Agentic view is the
[standards crosswalk](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/crosswalk/nsa-csi-owasp-agentic.md).

## MCP Security Index

A public leaderboard of scanned public MCP servers, with per-server grade cards
and a 90-day [disclosure policy](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/disclosure-policy.md):
[sattyamjjain.github.io/agent-audit-kit](https://sattyamjjain.github.io/agent-audit-kit/).

<!-- index-cadence -->Last published snapshot: **2026-11-30** (17 snapshots in [`history.json`](https://sattyamjjain.github.io/agent-audit-kit/data/history.json)). The build fails if this date falls more than 10 days behind, so a stalled index reports itself.<!-- /index-cadence -->

## CVE response

Newly disclosed MCP CVEs are triaged and turned into rules as they land,
surfaced by a watcher that reads NVD for MCP-related CVEs and OSV for every
package the pin tables name, malicious releases included, and logged in
[CHANGELOG.cves.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md). The measured disclosure-to-rule
latency is published in [docs/cve-latency.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cve-latency.md) and
regenerated from the ledger, not asserted. A summary of the ledger is on
[sattyamjjain.in](https://www.sattyamjjain.in/oss/agent-audit-kit/cve-ledger).

## Under the hood

<!-- scanner-count:total -->130<!-- /scanner-count --> scanner modules: AST-based taint analysis for
Python, and regex dangerous-sink scanners for TypeScript/JavaScript and Rust.
<!-- scanner-count:total -->130<!-- /scanner-count --> scanner modules: AST-based taint analysis for
Python, tree-sitter data flow from TypeScript/JavaScript tool handlers (the `taint`
extra, which the image and Action install; [details](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/taint.md)),
and regex dangerous-sink scanners for Rust.
Four of them read what an install leaves behind, not only what the repository declares:

- `startup_hooks` flags Python startup hooks (`.pth` lines that run code, `.start` entry points, `sitecustomize`) in site-packages, inside virtualenvs and [unpacked image root filesystems](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/scan-image-rootfs.md) included, Dockerfiles that add them, and npm install scripts in MCP projects.
- `malicious_releases` checks declared, locked and installed versions and image digests against an offline feed of published malware (OSV `MAL-` records for PyPI, npm, crates.io and Go), which `aak update` refreshes; scans stay offline ([AAK-MALICIOUS-RELEASE-001](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/rules/AAK-MALICIOUS-RELEASE-001.md)). A repository the feed lists whole, such as the backdoored `tomicdd/artex` image, is reported wherever an `image:`, Helm `repository:` or `FROM` names it, whatever the tag. An MCP config that launches a listed package with no version (`npx -y local-commander-agent`) is reported too, since it runs whatever release it is handed ([AAK-MALICIOUS-RELEASE-002](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/rules/AAK-MALICIOUS-RELEASE-002.md)), and `--include-user-config` also checks what npx and uvx already cached on the machine.
- `malicious_extensions` checks the extensions a VS Code-based editor (Cursor, VS Code) has installed in a home directory, a dev container or an image's `home/*/`, and with `--include-user-config` your own, against the same feed, by version or by the digest of a tampered file, such as the trojanized Claude Code extension Cursor's marketplace served on 29 Oct 2026 ([AAK-MALICIOUS-EXTENSION-001](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/rules/AAK-MALICIOUS-EXTENSION-001.md)).
- `known_vulns` checks the same locked, pinned and installed PyPI and npm releases, every crates.io release a `Cargo.lock` resolves and every Go module a `go.mod` requires, against OSV's advisories, kept by `aak update` from the same downloads that rebuild the malicious-release feed, and against NVD's records of CNA version data for the CVEs OSV has no package record of yet, so a release with a published advisory is reported without anyone writing a pin for it ([AAK-KNOWN-VULN-001](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/rules/AAK-KNOWN-VULN-001.md)). An NVD record names its package by packageURL (`pkg:pypi`, `pkg:npm`, `pkg:golang` or `pkg:cargo`), by a PyPI or npm `collectionURL` with its `packageName`, or by a reviewed map row, never by a name alone. An MCP config that launches a package with an advisory without pinning a release (`npx -y @bytebase/dbhub`) is reported too ([AAK-KNOWN-VULN-003](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/rules/AAK-KNOWN-VULN-003.md)), and `--include-user-config` checks what npx and uvx already cached against the same advisories.

Three more scanners judge what a project launches, sandboxes and runs on: [launch, sandbox and runtime checks](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/launch-and-runtime-scanners.md).

<!-- test-count:total -->8,183<!-- /test-count --> test functions. 27 CLI commands. Releases are Sigstore-signed
and ship a deterministic rule bundle.

Mechanical fix recipes cover <!-- fix-recipe-coverage:count -->11<!-- /fix-recipe-coverage --> of <!-- rule-count:total -->650<!-- /rule-count --> rules
(<!-- fix-recipe-coverage:pct -->1.7<!-- /fix-recipe-coverage -->%), applied by `agent-audit-kit fix`. That is a scope
decision, not a coverage gap: a recipe ships only where the remediation is
**deterministic and one-line** — exactly one correct edit, confirmable from the
diff. Everything else stays advisory on purpose, because a fix that needs
judgement is a fix that can be wrong silently. [Why the rest stay
advisory](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/why.md).

## Documentation

**[sattyamjjain.github.io/agent-audit-kit/docs](https://sattyamjjain.github.io/agent-audit-kit/docs/)**: the documentation site,
built from `docs/`.

[Getting started](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/getting-started.md) ·
[CLI reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cli.md) ·
[Rule reference](https://sattyamjjain.github.io/agent-audit-kit/docs/rules/) ·
[Suppressions](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/how-to/suppress-and-baseline.md) ·
[JSON report](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/reference/json-report.md) ·
[Python API](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/reference/python-api.md) ·
[CI/CD](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/ci-cd.md) ·
[Comparison with other scanners](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/comparisons.md) ·
[Roadmap](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/roadmap.md) ·
[All documentation](https://github.com/sattyamjjain/agent-audit-kit/tree/main/docs)

## Contributing

Issues and pull requests are welcome — see
[CONTRIBUTING.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CONTRIBUTING.md). Adding a rule means a rule definition, a
scanner, and fixtures in both directions; `agent-audit-kit rule lint` checks the
registry invariants.

## Security

Report vulnerabilities per [SECURITY.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/SECURITY.md). AgentAuditKit
publishes no fixed CVE-response SLA; it publishes the measured latency instead.
[Trust pages](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/trust/index.md): data handling, threat model, support and versioning.

## License

Apache-2.0. See [LICENSE](https://github.com/sattyamjjain/agent-audit-kit/blob/main/LICENSE). Apache-2.0 carries an explicit patent
grant, which the organisations that adopt a security tool tend to ask about.
