# How agent-audit-kit compares

_Context for people choosing a scanner for MCP-connected AI agents._

**Reviewed 2026-12-19.** That day every statement on this page about another
tool was checked against the public page it links to, and each one carries the
date it was checked. What could not be checked that day was removed. "Not in its
README" means we read the linked README on that date and found no mention of the
capability; the tool may still have it. Statements about agent-audit-kit (AAK)
link to the page, generated file or workflow that shows them, and
`tests/test_comparisons_aak_claims.py` fails when a capability cell here
disagrees with the CLI or the code. A weekly job
(`scripts/check_reviewed_dates.py`) fails once this date is more than 90 days
old.

If a claim here no longer holds, file an issue and we will correct it.

## At a glance

What AAK does, and where each answer is shown.

| Capability | agent-audit-kit | Shown in |
|---|---|---|
| Licence | Apache-2.0 | [LICENSE](https://github.com/sattyamjjain/agent-audit-kit/blob/main/LICENSE) |
| Network use in a default scan | None. The GitHub Action refreshes the feeds before its scan unless you set `update-feeds: 'false'`; every other network use is a flag or a command you choose | [Data handling](trust/data-handling.md) |
| Lists a live MCP server's tools | Yes, opt-in: `aak scan --live` starts each configured stdio server after you approve it, connects to each https server, and lists their tools, prompts and resources without calling a tool; `aak pin --live` and `aak verify --live` record and check what it lists | [Live enumeration](live.md) |
| Machine-wide discovery | Yes: `aak discover` without a path lists every client's user and machine-wide configs, and `aak scan --machine` scans them | [Scan your machine's AI clients](discover.md), [clients and files read](coverage/clients.md) |
| Hook inside a coding agent | Yes: `aak hook HOST EVENT` judges an edit or command before the host runs it, and denies one that adds a finding at or above `--fail-on` (default high) | [Config-gate hooks](config-gate.md) |
| Runs as an MCP server | Yes: `aak mcp serve`, local and offline | [The MCP server](mcp-server.md) |
| Agent plugin | Yes: the plugin in `integrations/plugin/`, and `aak integrate HOST`, which writes AAK's MCP entry, hooks or skills into a project | [The agent plugin](agent-plugin.md), [Put AAK into a project](integrate.md) |
| Runtime enforcement | Partial: `aak hook` can deny an agent's edit or a flagged install command; `aak proxy` logs MCP traffic, HTTP or stdio, and never blocks | [Config-gate hooks](config-gate.md), [MCP proxy](proxy.md) |
| IDE extension | VS Code: published to the Visual Studio Marketplace and Open VSX by the release workflow. Zed: built from source | [Editors](editors.md), [release.yml](https://github.com/sattyamjjain/agent-audit-kit/blob/main/.github/workflows/release.yml) |
| Server source analysis | Data flow in Python, and with the `taint` extra in TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP (sink patterns without the extra, none for Go); Swift by sink patterns only | [Tool-handler data flow](taint.md) |
| Pin and drift check | Yes: `aak pin` records the tool surface, `aak verify` fails when it changes, and `aak watch` keeps checking | [Pin and verify](how-to/pin-and-verify.md) |
| Dependency advisories | OSV and NVD records for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and Swift, plus a malicious-release feed, read offline | [Data handling](trust/data-handling.md) |
| Fleet inventory | MDM scripts run `aak discover` on each machine and `aak inventory merge` combines the results; there is no hosted service | [Fleet inventory](fleet.md) |
| OWASP Agentic Top 10 | Rules mapped to every entry; no rule reads part of ASI06 yet | [OWASP Agentic Top 10 coverage](coverage/owasp-agentic-top10.md) |
| OWASP MCP Top 10 | Rules mapped to every entry; no rule reads part of MCP08 yet | [OWASP MCP Top 10 coverage](coverage/owasp-mcp-top10.md) |
| Rules | <!-- rule-count:total -->879<!-- /rule-count --> | [Rules](rules.md) |
| Compliance frameworks | <!-- framework-count:total -->18<!-- /framework-count -->; `aak report --framework` writes a mapping of findings to a framework's controls, not an audit opinion | [CLI reference](cli.md) |
| Output formats | SARIF, JSON, JUnit, GitLab SAST, CSV and HTML reports; a CycloneDX SBOM and AI-BOM, a CycloneDX 1.7 CBOM, SPDX 2.3 and OpenVEX | [CLI reference](cli.md), [VEX and SBOM](vex.md) |
| Same findings for the same commit | Yes: the determinism benchmark re-runs a scan on a committed corpus and compares the SHA-256 of each run's finding set | [Determinism results](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md) |
| Public CVE-to-rule ledger | Yes, with the measured CVE-to-rule latency, counted to the merge to `main` | [CHANGELOG.cves.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md), [CVE latency](cve-latency.md) |
| Signed rule bundle | Yes: each release's `rules.json` carries a Sigstore signature that `aak verify-bundle` checks | [Verify a release](verify.md) |
| Published accuracy figures | MCPTox recall, a false-positive slice and the determinism run, each with its method | [Benchmarks](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/README.md) |
| CI integration | GitHub Action, pre-commit hook, CI templates for other platforms, Docker image | [GitHub Action](github-action.md), [CI/CD](ci-cd.md) |
| Self-scan | `.github/workflows/self-scan.yml` scans this repository on every pull request to `main` and fails on a CRITICAL finding; it is not a required check, so a red run does not block a merge | [self-scan.yml](https://github.com/sattyamjjain/agent-audit-kit/blob/main/.github/workflows/self-scan.yml) |

## Feature matrix vs the OSS scanners

Four tools that overlap most with AAK: three open-source scanners and
Microsoft's Agent Governance Toolkit (AGT), a runtime toolkit that also has a scan
command (checked 2026-12-28,
[its `mcp-scan` guide](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/tutorials/27-mcp-scan-cli.md)).
Every cell outside the agent-audit-kit column comes from the tool's README,
or from the docs page the last column links, read on the date given there.

| Capability | agent-audit-kit | Snyk Agent Scan | Cisco mcp-scanner | Ramparts | Microsoft AGT | Source, checked |
|---|---|---|---|---|---|---|
| Licence | Apache-2.0 | Apache-2.0; does not accept outside contributions | Apache-2.0 | Apache-2.0 | MIT | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#agent-scan-is-closed-to-contributions), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) (licence as GitHub reports it) |
| Account or API key to scan | None | A Snyk API token (`SNYK_TOKEN`); the free tier has a daily limit | None required; the Cisco AI Defense and LLM keys are optional | None named | None required; Azure credentials only for Azure-integrated features | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#quick-start), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Where analysis runs | On your machine | Local checks plus the Agent Scan API, which receives server configurations, tool names and descriptions, and skill content, with secrets redacted | YARA locally; its other two engines call the Cisco AI Defense API or an LLM provider | YARA locally, an LLM pass, and OSV.dev lookups for the packages of npx and uvx servers | In your application, at run time; its `mcp-scan` command runs on your machine or in CI | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#analysis-and-validation), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit); 2026-12-28: [AGT, mcp-scan](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/tutorials/27-mcp-scan-cli.md) |
| Lists a live MCP server's tools | Yes, opt-in (`aak scan --live`), after a per-server approval for stdio | Yes: starts stdio servers and connects to remote ones, with a consent prompt per server in interactive runs | Yes: remote HTTP and SSE, and stdio | Yes: HTTP, SSE and stdio | Yes: `mcp-scan`, in its `agent-os-kernel` package, starts stdio servers and connects to remote ones; `--static-only` does neither. Its MCP Security Gateway also sits in the tool-call path | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#interactive-consent-for-mcp-servers), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit); 2026-12-28: [AGT, mcp-scan](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/tutorials/27-mcp-scan-cli.md) |
| Machine-wide discovery | Yes (`aak discover`, `aak scan --machine`) | Yes: system, user, project and extension scope | Servers in well-known client configs (Windsurf, Cursor, Claude, VS Code) | Servers in Cursor, Windsurf, VS Code, Claude Desktop, Claude Code and Cline configs | Shadow AI Discovery across processes, configs and repositories | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#detection-coverage-by-scope), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Hook inside a coding agent | Yes (`aak hook`) | `snyk-agent-scan guard` installs Agent Guard hooks | Not in its README | Reads the hook commands in agent configs; installing a hook is not in its README | Plugins for Copilot CLI, Claude Code, Codex CLI and OpenCode | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#cli-parameters), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Runs as an MCP server | Yes (`aak mcp serve`) | Not in its README | Not in its README | Yes (`ramparts mcp-stdio`) | Not in its README | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Pin and drift check | Yes (`aak pin`, `aak verify`) | Not in its README | Not in its README | Fingerprints configs, tool definitions and skill files against a stored baseline | `mcp-scan fingerprint` saves a baseline and compares against it; drift monitoring in its MCP Security Gateway | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit); 2026-12-28: [AGT, mcp-scan](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/tutorials/27-mcp-scan-cli.md) |
| Server source analysis | Data flow in Python, and with the `taint` extra in TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP; Swift by sink patterns only | Not in its README | LLM alignment checking with cross-file dataflow, for Python, TypeScript, JavaScript, Go, Java, Kotlin, C#, Rust, Ruby and PHP | YARA over the scripts bundled with a skill | Not in its README | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Dependency advisories | OSV and NVD records for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and Swift, plus a malicious-release feed, offline | Not in its README | Python dependencies, through pip-audit | OSV.dev, online, for npx and uvx servers and exactly pinned skill dependencies | Typosquatting checks in its MCP Security Gateway | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| SARIF output | Yes | Not in its README; JSON with `--json` | Not in its README | Yes, SARIF 2.1.0 | Not in its README | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#cli-parameters), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| OWASP Agentic Top 10 | Rules mapped to every entry; no rule reads part of ASI06 yet | Not in its README | Not in its README | Not in its README; it tags the OWASP Agentic Skills Top 10 (AST01 to AST10) | Its repository description says it covers 10/10; its README badge says 7 full and 3 partial | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| OWASP MCP Top 10 | Rules mapped to every entry; no rule reads part of MCP08 yet | Not in its README | Not in its README | Every finding tagged with its OWASP MCP Top 10 id | A self-assessment in its docs: 7 covered, 3 partial | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit); 2026-12-28: [AGT, its mapping](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/compliance/mcp-owasp-top10-mapping.md) |
| Compliance frameworks | <!-- framework-count:total -->18<!-- /framework-count -->, each a mapping of findings to controls | Not in its README | Not in its README | Not in its README | Mappings to the OWASP Agentic Top 10, NIST AI RMF, the EU AI Act and SOC 2 in its docs | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Runtime enforcement | Partial: `aak hook` can deny an agent's edit; `aak proxy` never blocks | Agent Guard hooks; what they can stop is not in its README | Not in its README | Not in its README | Yes: tool calls, message sends and delegations pass a deterministic policy check before they run | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| IDE extension | VS Code on the Visual Studio Marketplace and Open VSX; Zed built from source | Not in its README | Not in its README | Not in its README | A VS Code extension (`agent-os-vscode`) in its repository | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Published accuracy figures | Yes: MCPTox recall, a false-positive slice and the determinism run | Not in its README | Not in its README | Not in its README | Not in its README | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |
| Fleet monitoring | Per-machine `aak discover` output merged by `aak inventory merge`; no hosted service | A background (MDM) mode that scans at intervals and reports to a Snyk Evo instance | Not in its README | `ramparts server`, a REST API for continuous monitoring | Not in its README | 2026-12-19: [Snyk](https://github.com/snyk/agent-scan#scanner-capabilities), [Cisco](https://github.com/cisco-ai-defense/mcp-scanner), [Ramparts](https://github.com/highflame-ai/ramparts), [AGT](https://github.com/microsoft/agent-governance-toolkit) |

## Other tools

| Tool | Licence | What its public page says, as relevant here | Source, checked |
|---|---|---|---|
| NVIDIA SkillSpector | Apache-2.0 | Scans agent skills. A static mode runs with `--no-llm`, and can still send dependency names and versions to OSV.dev unless you set up offline OSV snapshots. Runs as an MCP server. | [README](https://github.com/NVIDIA/SkillSpector), 2026-12-19 |
| Cisco skill-scanner | Apache-2.0, per its README badge | Scans agent skills, and publishes held-out recall, false-positive rate and F1 for each recommended setting. | [README](https://github.com/cisco-ai-defense/skill-scanner), 2026-12-19 |
| Cisco a2a-scanner | Apache-2.0 | Scans Agent-to-Agent (A2A) protocol implementations. GitHub reports its last push as 2026-04-16. | [Repository](https://github.com/cisco-ai-defense/a2a-scanner), 2026-12-19 |
| Aguara | Apache-2.0 | One binary, offline by default, and never calls an LLM. Its package checks match known malicious releases in npm, PyPI, Go, Rust, PHP, Ruby, Java and .NET against OSV records built into the binary. | [README](https://github.com/garagon/aguara), 2026-12-19 |
| AgentShield | MIT | `agentshield scan --compliance` maps findings to SOC 2, PCI DSS and ISO 27001. | [README](https://github.com/affaan-m/agentshield), 2026-12-19 |
| Semgrep | LGPL-2.1 (the `semgrep` repository) | General SAST. Its MCP server now ships in the main `semgrep` repository, which also lists a Claude Code plugin; the standalone `semgrep/mcp` repository is archived. | [semgrep README](https://github.com/semgrep/semgrep), [semgrep/mcp](https://github.com/semgrep/mcp), 2026-12-19 |
| MCP-Shield | MIT | GitHub reports its last push as 2025-04-26. | [Repository](https://github.com/riseandignite/mcp-shield), 2026-12-19 |
| Trail of Bits mcp-context-protector | Apache-2.0 | Archived on GitHub. | [Repository](https://github.com/trailofbits/mcp-context-protector), 2026-12-19 |

## Where another tool goes further

These are the gaps a developer meets first. The [roadmap](roadmap.md) lists
the current plan.

- Semantic judgement. Snyk Agent Scan sends component data to its Agent Scan
  API for analysis, Cisco mcp-scanner and Ramparts add LLM passes, and Cisco's
  behavioral analyzer checks server source against its own docstrings with an
  LLM (checked 2026-12-19:
  [Snyk](https://github.com/snyk/agent-scan#analysis-and-validation),
  [Cisco](https://github.com/cisco-ai-defense/mcp-scanner),
  [Ramparts](https://github.com/highflame-ai/ramparts)). A default AAK scan has
  no model in it; `--llm-scan` asks a model you choose, opt-in. If you need a
  model's judgement of skills and tool descriptions you did not write, run one
  of those beside AAK.
- Running package code in a sandbox. Cisco mcp-scanner downloads PyPI and npm
  packages and scans them in a Docker sandbox with behavioral analysis (checked
  2026-12-19, [README](https://github.com/cisco-ai-defense/mcp-scanner)). AAK
  reads files and never runs package code.
- Fleet monitoring. Snyk Agent Scan's background (MDM) mode scans each machine
  at intervals and reports to a Snyk Evo instance (checked 2026-12-19,
  [README](https://github.com/snyk/agent-scan#scanner-capabilities)). AAK's
  [fleet scripts](fleet.md) run `aak discover` on each machine and
  `aak inventory merge` combines the files; nothing is hosted.
- Runtime policy. Microsoft AGT checks each tool call, message send and
  delegation against policy before it runs, and sandboxes execution in four
  privilege rings (checked 2026-12-19,
  [README](https://github.com/microsoft/agent-governance-toolkit)). AAK's hook
  judges config edits and install commands, and its proxy never blocks.
- Hosted dashboards. AAK writes SARIF for the GitHub Security tab and has no
  hosted triage dashboard.
- Vulnerability research. AAK writes detections for disclosed CVEs and records
  each in a [public ledger](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md).
  It does not originate CVE research.

## When to pick agent-audit-kit

Many tools in this category find problems well. Pick AAK when the scan result
itself has to be kept, and re-checked later by someone who was not there:

- A dated obligation applies to you. AAK has packs for EU AI Act Article 50
  transparency, which has applied since 2026-08-02, and for Colorado SB 26-189
  ADMT developer documentation, due from 2027-01-01, as well as India DPDP,
  Singapore's Agentic AI Governance Framework, Alabama and Tennessee (the
  `--compliance` values in the [CLI reference](cli.md)). A pack maps findings
  to the law's controls. It is not an audit opinion.
- The answer has to be reproducible. The same commit scanned twice gives the
  same findings
  ([determinism results](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md)).
  A scanner whose analysis runs behind a versioned service API depends on the
  state of that service as well as on the commit.
- Nothing may leave the repository: an air-gapped review, or a rule that
  repository content is not sent to a third party
  ([data handling](trust/data-handling.md)).
- You need to show the rule set itself: a [signed rule bundle](verify.md), a
  public [CVE-to-rule ledger](cve-latency.md), and rules your security team can
  read, fork and diff.
- You need a drift check you can commit: `aak pin` writes the tool surface to a
  file, and `aak verify` fails the build when it changes
  ([pin and verify](how-to/pin-and-verify.md)).

### The EU AI Act dates

The EU AI Act's high-risk obligations were the deadline everyone planned
around. [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj),
the Digital Omnibus on AI, entered into force on 2026-07-27 and moved them:
Annex III standalone high-risk systems to 2027-12-02, Annex I product-embedded
systems to 2028-08-02. Article 50 transparency stayed where it was, on
2026-08-02.

The obligations got later, not smaller, and what they ask for is
documentation: intended purpose, risk management, robustness evidence and
records a person can check. Records of scans nobody kept cannot be rebuilt
afterwards.

## What we found nowhere else, and how we looked

These are negative claims, so each says what we read and when. On 2026-12-19 we
read the READMEs linked in the two tables above and found:

- No CVE-to-detection latency. AAK publishes one ([CVE latency](cve-latency.md)).
- No mention of OpenVEX or a CBOM. AAK writes both ([VEX and SBOM](vex.md)).
- No mention of India's DPDP Act or Colorado's ADMT law. The framework mappings
  we did find on 2026-12-19 are Microsoft AGT's (OWASP Agentic Top 10, NIST AI RMF, the EU AI
  Act and SOC 2, [README](https://github.com/microsoft/agent-governance-toolkit), and,
  checked 2026-12-28, the [OWASP MCP Top 10](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/compliance/mcp-owasp-top10-mapping.md))
  and AgentShield's (SOC 2, PCI DSS and ISO 27001,
  [README](https://github.com/affaan-m/agentshield)). AAK maps
  <!-- framework-count:total -->18<!-- /framework-count --> regulatory
  frameworks.

Offline runs are not unique to AAK. Aguara is offline by default, SkillSpector
has a `--no-llm` static mode, and Cisco mcp-scanner can scan saved JSON without
connecting to a server (checked 2026-12-19:
[Aguara](https://github.com/garagon/aguara),
[SkillSpector](https://github.com/NVIDIA/SkillSpector),
[Cisco](https://github.com/cisco-ai-defense/mcp-scanner)). Snyk Agent Scan needs
a Snyk token and analyses through its API (checked 2026-12-19,
[README](https://github.com/snyk/agent-scan#quick-start)).

---

## GitLab Agentic SAST 18.11 (2026-04-17)

_Merged here from `docs/comparison-gitlab-agentic-sast.md` in v0.3.86._

GitLab 18.11 made Agentic SAST Vulnerability Resolution generally available for
GitLab Ultimate customers using GitLab Duo Agent Platform. After a SAST scan,
an agent analyses confirmed true positives, generates a fix and opens a merge
request with a confidence score (checked 2026-12-19,
[Help Net Security, 2026-04-17](https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/)).
GitLab's SAST page lists the feature as Ultimate only (checked 2026-12-19,
[GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/)).
It fixes findings in general application code; AAK reads agent configuration
and the code around it. The two do different jobs.

| Dimension | agent-audit-kit | GitLab | Source, checked |
|---|---|---|---|
| Licence and tier | Apache-2.0, no paid tier | Agentic SAST Vulnerability Resolution is in Ultimate only; basic SAST with open-source analyzers is in every tier | [GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/), 2026-12-19 |
| What it does with a finding | Reports it with a remediation; `aak fix` makes mechanical fixes and `aak suggest --auto-pr` opens a draft pull request | An agent writes a fix for a confirmed true positive and opens a merge request with a confidence score | [Help Net Security](https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/), 2026-12-19 |
| MCP and agent configuration | Scanned: MCP configs, hooks, skills, instruction files and A2A cards | Neither source mentions MCP or agent configuration files | [Help Net Security](https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/), [GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/), 2026-12-19 |
| OWASP mapping | Per rule, published as JSON (`public/owasp-agentic-coverage.json`) | Neither source mentions OWASP | [Help Net Security](https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/), [GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/), 2026-12-19 |
| Rules | <!-- rule-count:total -->879<!-- /rule-count --> | Neither source states a rule count | [Help Net Security](https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/), [GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/), 2026-12-19 |
| Vulnerability management | None hosted: SARIF for the GitHub Security tab, and `aak diff` to gate on new findings only | Ultimate adds vulnerability management and new findings in merge request reports | [GitLab SAST docs](https://docs.gitlab.com/user/application_security/sast/), 2026-12-19 |
