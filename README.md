<h1 align="center">AgentAuditKit</h1>

<p align="center"><strong>The missing <code>npm audit</code> for AI agents.</strong></p>

<p align="center">Maintained by <a href="https://www.sattyamjjain.in">Sattyam Jain</a> · <a href="https://auditkit.sattyamjjain.in">auditkit.sattyamjjain.in</a></p>

<!--mcp-name: io.github.sattyamjjain/agent-audit-kit-->

<p align="center">
  <a href="https://github.com/sattyamjjain/agent-audit-kit/actions/workflows/ci.yml"><img src="https://github.com/sattyamjjain/agent-audit-kit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/agent-audit-kit/"><img src="https://img.shields.io/pypi/v/agent-audit-kit.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.9+-blue.svg" alt="Python 3.9+"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="#what-it-finds"><img src="https://img.shields.io/badge/rules-869%20(427%20detection%2C%20442%20version%20pins)-blue.svg" alt="Rules: 869 (427 detection rules, 442 per-CVE version pins)"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sattyamjjain/agent-audit-kit"><img src="https://api.scorecard.dev/projects/github.com/sattyamjjain/agent-audit-kit/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/17948"><img src="https://www.bestpractices.dev/projects/17948/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/#how-to-cite-this-report"><img src="https://img.shields.io/badge/cite-State_of_MCP_Security_2026_v2.1-informational.svg" alt="Cite the State of MCP Security 2026 report, version 2.1"></a>
  <!-- fp-badge --><a href="https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md"><img src="https://img.shields.io/badge/benign--slice%20534%20MCP%20configs-0%20HIGH%2FCRIT%20findings%2C%200%20false-brightgreen.svg" alt="Benign-slice false-positive measurement: 534 MCP configs scanned, no HIGH/CRITICAL finding to judge"></a><!-- /fp-badge -->
</p>

<p align="center">
  <a href="https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/docs/assets/demo.gif"><img src="https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/docs/assets/demo.png" alt="Terminal demo, opens the animated version: aak --version, then aak scan . reports a CRITICAL AAK-MCP-008 finding, an MCP server whose headersHelper runs a shell command, then aak score . gives 25 out of 100, grade F" width="800"/></a>
</p>

Static security scanner for MCP-connected AI agent pipelines. It finds
misconfigurations, hardcoded secrets, tool poisoning, rug pulls, trust-boundary
violations and tainted data flows across **25 agent platforms**, and maps what it
finds to the controls of 18 compliance frameworks.

It runs fully offline on Linux, macOS and Windows. No account, no telemetry, no
model in the loop. An independent project, not affiliated with Anthropic, OWASP,
npm, GitHub or the MCP project.

## Quick start

```bash
uvx agent-audit-kit scan .
pipx install agent-audit-kit
pip install agent-audit-kit
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:0.7.17 scan /project
```

`uvx` runs it once; `pipx` or `pip` installs `aak`; [binaries](https://sattyamjjain.github.io/agent-audit-kit/docs/install/) need no Python (Homebrew, Scoop, aqua: unverified; winget: pending).
The [browser playground](https://sattyamjjain.github.io/agent-audit-kit/docs/playground/) scans one pasted file.
`aak rule show <ID>` explains a finding offline, and
[suppressions](https://sattyamjjain.github.io/agent-audit-kit/docs/how-to/suppress-and-baseline/)
accept one.

A CRITICAL finding fails the scan; `--fail-on none` only reports.
[`aak check-file .mcp.json`](https://sattyamjjain.github.io/agent-audit-kit/docs/check-file/)
checks one file, or `--stdin` content, in under a second.
`aak scan --machine` scans this machine's agent configs ([how](https://sattyamjjain.github.io/agent-audit-kit/docs/discover/)).

As a pre-commit hook:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/sattyamjjain/agent-audit-kit
    rev: v0.7.17
    hooks:
      - id: agent-audit-kit
```

The hook runs when a commit changes an agent config, instruction file, manifest,
lockfile, workflow or Dockerfile, and fails the commit on a HIGH or CRITICAL
finding. For an MCP server, whose source files carry the taint and sink rules, use
`agent-audit-kit-all` instead: it runs on every commit. Releases up to 0.6.39
published a hook that selected no file; if you pin one, run
`pre-commit autoupdate`.

In CI:

```yaml
# .github/workflows/agent-security.yml (job needs permissions: security-events: write)
- uses: sattyamjjain/agent-audit-kit@v0.7.17
  id: scan
  with:
    severity: medium
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

The action writes SARIF and never uploads it; the second step puts findings in
the GitHub Security tab. Its `update-feeds` input (default `'true'`) runs
`agent-audit-kit update --nvd-days 0` in the container first, so the scan checks
releases against the malware and advisories OSV published that day rather than
the copies bundled with the release; set it to `'false'` for an offline scan. Full
[GitHub Action reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/github-action.md) ·
[CLI reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cli.md) ·
[pre-commit hook](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/ci-cd.md).

`fail-on` (and `--ci`) doesn't count the rules held in
[`rules/gating.py`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/agent_audit_kit/rules/gating.py)
yet, the instruction-file rules (`AAK-AGENT-*`) among them: they report but don't fail a
build until their precision is published, or, for a rule measured below its bar, until it is
fixed and measured again.

## In your assistant

One [plugin](https://sattyamjjain.github.io/agent-audit-kit/docs/agent-plugin/) brings the
[Agent Skills](https://sattyamjjain.github.io/agent-audit-kit/docs/agent-skills/), MCP
server, config-gate hooks and language server, pinned and offline. Checked in Claude
Code and Codex only.

| Assistant | Install |
|---|---|
| Claude Code | `/plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `/plugin install agent-audit-kit@agent-audit-kit` |
| Codex | `codex plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `codex plugin add agent-audit-kit@agent-audit-kit` |
| Copilot CLI | `copilot plugin install sattyamjjain/agent-audit-kit-plugin` |
| VS Code | Chat: Install Plugin from Source |
| Grok Build | import as a marketplace |
| Gemini CLI | `gemini extensions install https://github.com/sattyamjjain/agent-audit-kit-plugin` |
| Kiro | import as a power |
| Project config | [`aak integrate HOST`](https://sattyamjjain.github.io/agent-audit-kit/docs/integrate/) |

## What it finds

<!-- rule-count:total -->869<!-- /rule-count --> rules across 14 security categories: <!-- rule-count:detection -->427<!-- /rule-count --> detection rules and
<!-- rule-count:pins -->442<!-- /rule-count --> per-CVE version pins, which report a release inside a CVE's affected range
([how a pin is counted](https://sattyamjjain.github.io/agent-audit-kit/docs/rules/#summary)).

| Category | Rules | What it detects |
|----------|:-----:|-----------------|
| **MCP Configuration** | <!-- category-count:MCP_CONFIG -->83<!-- /category-count --> | Missing auth, wildcard CORS, `0.0.0.0` binds, SSRF, OAuth 2.1 and RFC 9728 gaps, auth middleware that checks only `/api/` while other routes stay open, a Docker MCP Gateway below 0.43.1, published beyond loopback or given the Docker socket, MCP Toolbox tools whose `authRequired` the server ignores |
| **Supply Chain** | <!-- category-count:SUPPLY_CHAIN -->484<!-- /category-count --> | Unpinned packages, container images with no digest, typosquats, install scripts, and verified CVE version pins |
| **Tool Poisoning** | <!-- category-count:TOOL_POISONING -->43<!-- /category-count --> | Invisible Unicode, prompt injection in tool and parameter descriptions, rug pulls |
| **Secret Exposure** | <!-- category-count:SECRET_EXPOSURE -->28<!-- /category-count --> | Provider keys, tokens in configs and env files, credentials in logs, server keys that fall back to a placeholder such as replace-me |
| **Agent Config** | <!-- category-count:AGENT_CONFIG -->27<!-- /category-count --> | Permission escalation, auto-approve, headless trust in CI, an instruction file that launches `claude` with permission checks off, and instruction files that tell the agent to run a script from the repository |
| **A2A Protocol** | <!-- category-count:A2A_PROTOCOL -->20<!-- /category-count --> | Missing mutual auth, unbounded delegation, transitive trust |
| **Hook Injection** | <!-- category-count:HOOK_INJECTION -->22<!-- /category-count --> | Hook RCE, exfiltration through the hook files of nine clients, a PreToolUse hook whose script is missing, the command a plugin's language server or monitor starts, git configs in the tree that make git run a program (core.fsmonitor, filters) |
| **Taint Analysis** | <!-- category-count:TAINT_ANALYSIS -->49<!-- /category-count --> | `@tool` parameters reaching shell, SQL, filesystem and network sinks, a request header that picks the class the server imports (across files), request credentials that log into the database, a server's tool-schema `$ref` the client fetches |
| **Transport Security** | <!-- category-count:TRANSPORT_SECURITY -->27<!-- /category-count --> | Cleartext transports, DNS rebinding, session and body-size limits, a localhost-only gate decided by the `Host` header instead of the socket peer |
| **Legal Compliance** | <!-- category-count:LEGAL_COMPLIANCE -->21<!-- /category-count --> | Copyleft licences, PII surface, and regional AI duties |
| **Trust Boundaries** | <!-- category-count:TRUST_BOUNDARY -->50<!-- /category-count --> | Project-scoped trust, untrusted workspace escalation, a bare `Bash` or `mcp__server` allow, a settings `env` that turns a hook or guard off, an allow that runs `rm`, `kubectl delete` or `git push --force` with any arguments, a model provider re-pointed in `.claude/settings.json` or Codex's `config.toml`, `permissions.ask` as the only control while bypass mode stays available, a pg_hba.conf `trust`, `peer` or `ident` line, a compose database published beyond loopback with a password anyone can guess |
| **MCP Server Card** | <!-- category-count:MCP_SERVER_CARD -->4<!-- /category-count --> | Static audit of SEP-1649 server cards |
| **Composition** | <!-- category-count:COMPOSITION -->3<!-- /category-count --> | Risk that exists only between components, not in any one of them |
| **Agentic Skills** | <!-- category-count:AGENTIC_SKILL -->8<!-- /category-count --> | OWASP Agentic Skills Top 10 surface in skill bundles |

Scanners reading an MCP server config at the project root read it at each of these
paths (`discovery.MCP_SERVER_CONFIGS`): <!-- mcp-config-locations -->`.mcp.json`, `claude_desktop_config.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `.github/mcp.json`, `.windsurf/mcp.json`, `.amazonq/mcp.json`,
`.gemini/settings.json`, `.continue/config.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`, `.junie/mcp/mcp.json`,
`.factory/mcp.json` and `mcp.json`<!-- /mcp-config-locations -->, and each other client's config in its own
dialect ([client table](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/clients.md)).

Every finding carries severity, evidence, file, remediation and, where it has one, a line.
Each rule has a page in the [rule reference](https://sattyamjjain.github.io/agent-audit-kit/docs/rules/); add [your own](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/custom-rules.md).

## Why not a hosted scanner

- **Offline and deterministic.** Your code and secrets never leave the machine,
  and the same input always yields the same findings, measured at
  [20/20 identical runs, 0% variance](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md).
  An LLM in the loop cannot promise that, and CI diffs need it.
- **Compliance mapping, not just findings.** SARIF, PDF reports that map findings
  to the controls of 18 frameworks, a CycloneDX/SPDX SBOM, and an OpenVEX document
  that joins to it on purl. A mapping shows which controls a finding touches; it is
  not an audit opinion.
- **Pin and verify.** `pin` fingerprints a tool surface at approval; `verify`
  re-checks it afterwards, so a server that changes its tools after you approved them
  is caught. See the
  [Deadbugz case study](https://github.com/sattyamjjain/agent-audit-kit/blob/main/examples/case-studies/deadbugz-delayed-metadata/README.md).

The hand-adjudicated
[benign-slice false-positive rate](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md)
covers MCP server configs only. Instruction files (`CLAUDE.md`, `AGENTS.md` and
the like) are not in the slice, and an outside report on 930 repositories
([#771](https://github.com/sattyamjjain/agent-audit-kit/issues/771))
exposed `AAK-AGENT-002` on them, fixed in
[v0.6.8](https://github.com/sattyamjjain/agent-audit-kit/releases/tag/v0.6.8).
Instruction files now have
[their own benign slice](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/instruction_files/RESULTS.md),
built from that report's corpus; it has no rate until it is adjudicated.

## What we measured

From the [State of MCP Security 2026](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/)
report ([how to cite](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/#how-to-cite-this-report);
[census summary](https://www.sattyamjjain.in/research/state-of-mcp-security-2026)):

- <!-- report:corpus -->18,146<!-- /report --> distinct public MCP configs scanned.
- <!-- report:noauth-pct -->40.9<!-- /report -->% (<!-- report:noauth-n -->7,426<!-- /report -->) declare no credential or recognised auth header for a remote server.
- <!-- report:rfc9728-n -->0<!-- /report --> reference RFC 9728 Protected-Resource-Metadata discovery in the config.
- <!-- report:inline-auth-pct -->13.6<!-- /report -->% (<!-- report:inline-auth-n -->1,221<!-- /report -->/<!-- report:inline-auth-d -->9,002<!-- /report -->) of remote configs carry a credential field, such as an `Authorization` header, in the config itself. The scan reads the field, not its value, so a literal and an env-var reference count alike.

These regenerate from `results.json`, and CI asserts them so they cannot
drift.

How often the rules flag what they should, on corpora AAK's authors did not build, is on the
[accuracy page](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/explanation/accuracy.md):
each rate with its denominator, 95% interval and run date, and whether the rules were tuned on it.

Rules alone are weak on malicious skills. On the held-out split of MaliciousSkillBench they flagged
280 of 839 malicious skills at HIGH or above, and 119 of 545 benign ones, in one untuned run on
2026-12-19; at MEDIUM or above they flag most of both. `--llm-scan` is the opt-in for that class,
and has been measured only on MCP tool descriptions so far
([what the rules alone catch](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/coverage/owasp-agentic-skills-top10.md#what-the-rules-alone-catch)).

Coverage: [Identity Briefing interviewed Sattyam](https://www.identitybriefing.com/p/ai-agent-security-mcp-permissions-testing) about the <!-- report:corpus -->18,146<!-- /report -->-config census and the live authentication probe (Danny Perry, November 2026).

## Compliance evidence

PDF and text reports mapped to 18 frameworks, among them **EU AI Act Article 50**
(transparency, in force since 2026-08-02) and **Colorado SB 26-189 ADMT** (in force
from 2027-01-01).

```bash
pip install 'agent-audit-kit[pdf]'   # reportlab, for the PDF
agent-audit-kit report . --framework eu-ai-act --format pdf
agent-audit-kit sbom . --format cyclonedx -o sbom.cdx.json
agent-audit-kit vex  . -o vex.openvex.json
```

Every control row cites a real clause, and a row the scanner cannot evidence
says so instead of printing a tick. `aak scan --compliance <framework>` lists each
control's findings; an
[evidence bundle](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/evidence.md)
holds every framework's report.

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
| **ASI01** | Agent Goal Hijack | 27 | static, dynamic |
| **ASI02** | Tool Misuse and Exploitation | 243 | static, opt-in, dynamic |
| **ASI03** | Identity and Privilege Abuse | 292 | static, opt-in, dynamic |
| **ASI04** | Agentic Supply Chain Vulnerabilities | 515 | static, opt-in, dynamic |
| **ASI05** | Unexpected Code Execution (RCE) | 201 | static, opt-in, dynamic |
| **ASI06** | Memory & Context Poisoning | 22 | static, gap, dynamic |
| **ASI07** | Insecure Inter-Agent Communication | 43 | static, opt-in, dynamic |
| **ASI08** | Cascading Failures | 25 | static, dynamic |
| **ASI09** | Human-Agent Trust Exploitation | 25 | static, dynamic |
| **ASI10** | Rogue Agents | 8 | static, dynamic |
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

<!-- index-cadence -->Last published snapshot: **2026-12-28** (21 snapshots in [`history.json`](https://sattyamjjain.github.io/agent-audit-kit/data/history.json)). The build fails if this date falls more than 10 days behind, so a stalled index reports itself.<!-- /index-cadence -->

## CVE response

A watcher reads NVD for MCP-related CVEs, OSV for every package the pin tables
name, malicious releases included, and GitHub repository advisories. New CVEs are
triaged into rules and logged in
[CHANGELOG.cves.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md). [docs/cve-latency.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cve-latency.md)
measures days from NVD publication to the merge, not to the release. A summary of the ledger is on
[sattyamjjain.in](https://www.sattyamjjain.in/oss/agent-audit-kit/cve-ledger).

## Under the hood

<!-- scanner-count:total -->156<!-- /scanner-count --> scanner modules: AST-based taint analysis for
Python, tree-sitter data flow from TypeScript/JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP tool handlers (the `taint`
extra, which the image and Action install; [details](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/taint.md)).
Seven read what an install leaves behind or what a project launches and runs on.
`malicious_releases` checks declared, locked and installed releases against an offline feed of
published malware, and `known_vulns` checks them against OSV's, NVD's and repository advisories;
`aak update` refreshes both feeds; scans stay offline. All seven, with what each reads:
[install, launch and runtime checks](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/launch-and-runtime-scanners.md).

<!-- test-count:total -->13,366<!-- /test-count --> test functions. 36 CLI commands. Releases are Sigstore-signed,
[SLSA-attested](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/verify.md), with a deterministic rule bundle.

Mechanical fix recipes cover <!-- fix-recipe-coverage:count -->307<!-- /fix-recipe-coverage --> of <!-- rule-count:total -->869<!-- /rule-count --> rules
(<!-- fix-recipe-coverage:pct -->35.3<!-- /fix-recipe-coverage -->%), applied by `agent-audit-kit fix`. A recipe
ships only where the remediation is **deterministic and one-line**: exactly one
correct edit, confirmable from the diff. [Why the rest stay
advisory](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/fix.md#the-recipes).

## Documentation

**[sattyamjjain.github.io/agent-audit-kit/docs](https://sattyamjjain.github.io/agent-audit-kit/docs/)**.

[Start here](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/start/index.md) ·
[Tutorial](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/tutorials/first-scan.md) ·
[MCP server guide](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/guides/secure-your-mcp-server.md) ·
[CLI reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/cli.md) ·
[Rules](https://sattyamjjain.github.io/agent-audit-kit/docs/rules/) ·
[Suppressions](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/how-to/suppress-and-baseline.md) ·
[JSON report](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/reference/json-report.md) ·
[Python API](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/reference/python-api.md) ·
[CI/CD](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/ci-cd.md) ·
[Comparisons](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/comparisons.md) ·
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

Apache-2.0. See [LICENSE](https://github.com/sattyamjjain/agent-audit-kit/blob/main/LICENSE). The bundled
vulnerability data keeps its own licences: [NOTICE](https://github.com/sattyamjjain/agent-audit-kit/blob/main/NOTICE).
