# How agent-audit-kit compares

_Context for decision-makers evaluating MCP / AI-agent static scanners._

**Reviewed 2026-12-06.** One date for the whole page. On that day each
competitor fact was re-checked against the project's README, changelog and
repository metadata (stars, last push, licence), or, for a commercial product,
against the vendor's own pages. A cell marked ‡ was not reached by that review
and still carries what the 2026-09-16 review found. A weekly job
(`scripts/check_reviewed_dates.py`) fails once this date is more than 90 days
old.

Verifiable claims only. If you find a claim here that no longer holds,
file an issue and we will correct it (best-effort, no fixed clock).

## At a glance

| | agent-audit-kit | Microsoft AGT | Snyk Agent Scan (ex Invariant `mcp-scan`) | Semgrep | Check Point Lakera Guard |
|---|---|---|---|---|---|
| License | Apache-2.0 | MIT | Apache-2.0 client, closed to outside contributions | Community Edition open source, platform paid | Proprietary |
| Scope | Static scanner + compliance evidence | Runtime governance: policy engine, MCP Security Gateway, sandbox rings | Finds and scans installed agents; Agent Guard runtime hooks for Claude Code, Cursor, Codex and Copilot | General SAST, supply chain and secrets; no MCP-specific rules stated | Runtime guardrail |
| Account / cloud required | No | No, with Azure-native paths ‡ | Yes ([its README](https://github.com/snyk/agent-scan#quick-start): sign up and `export SNYK_TOKEN=` before any scan; the free tier has a daily limit) | Optional: Community Edition runs offline, the platform is a service | Yes |
| Cloud round-trip | No | No ‡ | Yes. Its README's ["Analysis and Validation"](https://github.com/snyk/agent-scan#how-it-works) section says it validates discovered components with the Agent Scan API and sends MCP server configurations, tool names and descriptions, and skill content, with secrets redacted first | Optional | Yes |
| Connects to a live MCP server and lists its tools | No: reads the tools a config declares and saved `tools/list` output | Yes, through its gateway at runtime | Yes: starts stdio servers after per-server consent, connects to remote ones | No | Not stated |
| Compliance-evidence PDF | **Yes** (EU AI Act, SOC 2, ISO 27001+42001, HIPAA, NIST AI RMF, Singapore, India DPDP, **Alabama DPPA**, **Tennessee SB 1580**, **Colorado SB 26-189 ADMT**, **EU AI Act Art. 50**, **RBI MRM 2026 para 55**) | No PDF found; maps OWASP Agentic, NIST AI RMF, EU AI Act and SOC 2 | No (no compliance mapping) | No | No |
| Regional / US-state compliance | Yes (India DPDP, RBI MRM 2026, Singapore, Alabama, Tennessee, Colorado) | No | No | No | No |
| Signed rule bundle | Yes (Sigstore) | Partial: SLSA provenance on releases ‡ | No: it GPG-signs release checksums and ships an SBOM, but there is no rule set on disk to sign ‡ | No | No |
| Deterministic (reproducible CI) | **Yes** | Yes, sub-millisecond policy enforcement ‡ | No: analysis runs through the Agent Scan API against a dated API model, so a result depends on service state as well as the commit | Partial ‡ | No ‡ |
| Public CVE-to-rule ledger | **Yes** ([CHANGELOG.cves.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md), with the measured [CVE-to-rule latency](cve-latency.md)) | No ‡ | No | No | No |
| MCP Security Index / leaderboard | **Yes**: server count and last-snapshot date are [stated once in the README](https://github.com/sattyamjjain/agent-audit-kit/blob/main/README.md#mcp-security-index), which `scripts/index_cadence.py` writes from the published `history.json` | No | No | No | No |
| Pin + drift verification of tool surface | **Yes** (`pin`, `verify`, `watch`) | Partial: drift monitoring | Not in its current README. Its source modelled a `ServerSignature` of the tool surface on 2026-09-16, with no pin or verify command | No | No |
| Runtime enforcement | No: `aak proxy` logs HTTP traffic and never blocks | Yes | Agent Guard hooks in the coding agents above | No | Yes |
| OWASP Agentic Top 10 coverage | 10/10 | Its About line claims 10/10; its README badge says 7 full and 3 partial | Not advertised | No mapping stated | Partial ‡ |

## Microsoft Agent Governance Toolkit (Apr 2 2026)

Microsoft [open-sourced AGT](https://github.com/microsoft/agent-governance-toolkit)
under MIT license on April 2 2026, with broad coverage on Apr 16
([Help Net Security](https://www.helpnetsecurity.com/2026/04/03/microsoft-ai-agent-governance-toolkit/),
[InfoWorld](https://www.infoworld.com/article/4155591/microsofts-new-agent-governance-toolkit-targets-top-owasp-risks-for-ai-agents.html)).
It was the first major-vendor entry to claim 10/10 OWASP Agentic Top 10
coverage with deterministic sub-millisecond policy enforcement. On
2026-12-06 its About line still claims 10/10, while the badge in its README
counts 7 risks as fully covered and 3 as partly.

AGT works at a different layer. agent-audit-kit runs at CI time and ship
time: a **static scanner + compliance evidence** generator that you run on a
repo to catch issues before deployment and to produce auditor-ready PDFs (EU AI
Act Art. 15, ISO 42001, Alabama DPPA, Tennessee SB 1580, Colorado SB 26-189
ADMT, etc.). AGT runs at **runtime**. Its README on 2026-12-06 lists Shadow AI
Discovery across processes, configs and repositories, an MCP Security Gateway
with sandbox rings, plugins for Claude Code, Copilot CLI, Codex CLI and
OpenCode, `agt red-team scan` with seven fuzz targets, a reusable
`agt verify --strict` Action, and mappings to the OWASP Agentic Top 10, NIST AI
RMF, the EU AI Act and SOC 2.

Use both: `agent-audit-kit` tells an auditor your design is sound, and AGT
tells them your runtime behaved. AGT's README mentions no compliance PDF and
no regional or US-state law. AAK does not read AGT policies, and no such
integration is on the [roadmap](roadmap.md).

## SnapLogic AI Gateway + Trusted Agent Identity (Apr 16 2026)

[SnapLogic announced](https://www.globenewswire.com/news-release/2026/04/16/3275117/0/en/SnapLogic-Announces-AI-Gateway-and-Trusted-Agent-Identity-to-Power-the-Era-of-Digital-Labor.html)
enterprise iPaaS primitives for agent identity + governance. Signal: "agent
identity" is now a vendor-category, not a feature. agent-audit-kit's
`pin` + `verify` commands already cover the "is this the agent I
expected?" question for MCP tool surface; SnapLogic extends the same
idea to cross-enterprise RPA / iPaaS flows. Complementary, not
competing.

## What we are NOT better at

These are the gaps a developer meets first. The [roadmap](roadmap.md) says
which ones the current plan closes.

- **Live servers.** AAK cannot start or connect to an MCP server and list its
  tools; it reads what a repository commits. Six of the eleven head-on
  open-source tools in the 2026-12-06 survey can (Snyk Agent Scan, Cisco
  mcp-scanner, Tencent A.I.G, Ramparts, MCP-Shield, Nova Proximity).
- **Machine-wide discovery.** `aak discover` reads project configs for the
  platforms it knows and a few home-directory files. Snyk Agent Scan
  enumerates agents at system, user, project and extension scope, and Aguara
  lists servers in 17 clients.
- **Runtime hooks and agent packaging.** AAK ships no hook that runs inside a
  coding agent and no MCP-server or plugin mode. Snyk (Agent Guard), Microsoft
  AGT, Endor Labs and GitGuardian ship hooks; Ramparts, NVIDIA SkillSpector and
  Semgrep each offer an MCP server.
- **A published IDE extension.** The VS Code and Zed extensions are built from
  source and are on no marketplace. Cisco's IDE scanner is on the VS Code
  Marketplace.
- **Multi-model analysis.** Snyk's acquisition of Invariant Labs bought them a
  proprietary corpus and a multi-model pipeline behind the Agent Scan API.
  Their ToxicSkills recall claim (90 to 100%, vendor figure ‡) is out of reach
  for a deterministic scanner. If you need semantic coverage on skills you
  don't author, run both.
- **Hosted dashboards.** We ship SARIF for the GitHub Security tab. If you want
  a hosted triage dashboard, a commercial product is easier.
- **Vulnerability research.** We ship detection for disclosed MCP CVEs on a
  best-effort basis, tracked in a public ledger. We do NOT originate CVE
  research; Invariant, Palo Alto Unit 42, HiddenLayer, Check Point and others
  do.

## Finding things, and proving you looked

This page used to split the field into OSS and commercial. That split no
longer describes anything: the largest scanner in the category is free and
Apache-2.0, and is developed faster than this one. Sorting by licence sorts
by the wrong axis.

The distinction that survives is between a scanner that **finds** things and
a scanner that also produces the **evidence an auditor accepts**. Those are
different products that happen to read the same files. Most tools in this
category do the finding, and do it well. Reach for the evidence kind only
when somebody is going to ask you to show your work.

### When the evidence is the deliverable

Pick agent-audit-kit when a scan result has to survive being looked at by
somebody who was not in the room:

- **A dated obligation already applies to you.** EU AI Act Article 50
  transparency has applied since 2026-08-02 and was not deferred. Colorado
  SB 26-189 ADMT developer documentation is due from 2027-01-01. India DPDP,
  Singapore's Agentic AI Governance Framework, Alabama and Tennessee each
  have a pack here. Snyk Agent Scan's README, docs and source tree mention
  none of these; it is a different product.
- **The answer has to be reproducible.** The same commit scanned twice must
  produce byte-identical output, because "it flagged that last month" is
  only usable as evidence if you can re-run it and get the same file. A
  scanner whose analysis happens behind a versioned service API cannot
  promise that, however good the analysis is.
- **Nothing may leave the repository.** Air-gapped review, or a legal
  position that repository content is not sent to a third party for
  processing.
- **You need to prove the rule set itself.** A signed rule bundle, a public
  CVE-to-rule ledger, and a rule set your security team can read, fork and
  diff. A service's detections can be excellent and still not be auditable
  artifacts.
- **You need a drift primitive, not a drift feeling.** `pin` writes the tool
  surface to a file you commit; `verify` fails the build when it changes.

### When something else is the better tool

- **You want the widest agent and skill discovery, or live server checks.**
  Snyk Agent Scan enumerates more agent surfaces than this project does,
  across system, user, project and extension scope, and lists a live server's
  tools after you consent. If the question is "what is installed on these
  machines", start there.
- **You want a scanner your coding agent can call.** Ramparts and NVIDIA
  SkillSpector run as MCP servers, and Cisco mcp-scanner ships a Claude Code
  plugin folder. AAK has neither yet.
- **You want fleet monitoring, a vendor SLA, or a hosted triage
  dashboard.** AAK emits SARIF and stops; someone else runs the dashboard.
- **You want semantic judgement of skills and tool descriptions.** That is
  a model-shaped problem and a deterministic scanner is the wrong shape for
  it. AAK's `--llm-scan` asks a model you choose, opt-in; tools built around
  a model go further. Run both; they disagree in useful ways.

### Why this gets more true in 2027 and 2028, not less

The EU AI Act's high-risk obligations were the deadline everyone planned
around. [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj),
the Digital Omnibus on AI, entered into force on 2026-07-27 and moved them:
Annex III standalone high-risk systems to **2027-12-02**, Annex I
product-embedded systems to **2028-08-02**. Article 50 transparency stayed
where it was, on 2026-08-02.

Read that as a schedule, not a reprieve. The obligations did not get
smaller, they got later, and what they ask for at the end of them is
documentation: intended purpose, risk management, robustness evidence,
records that a human can audit. Detection coverage is what you need this
quarter. The evidence stack is what you need on those two dates, and it is
the part that cannot be assembled retroactively from a scanner that did not
keep records.

## The honest state of the market

The 2026-12-06 survey counted at least 41 products that compete or overlap.
The open-source pre-deploy scanners are Snyk Agent Scan, Cisco's
`mcp-scanner`, `skill-scanner` and `a2a-scanner`, NVIDIA SkillSpector, Tencent
A.I.G, Aguara, AgentShield, Ramparts, mcp-watch and Nova Proximity. MCP-Shield
has had no push since 2025-04-26, and Trail of Bits archived
`mcp-context-protector` on 2026-11-06. Code and supply-chain platforms added
agent coverage during 2026 (Semgrep, Socket, Endor Labs, GitGuardian, and
GitHub's code scanning for AI applications, in public preview since
2026-10-28). Most commercial posture and runtime platforms have been bought by
a larger security vendor since mid-2025.

Measured against that field on 2026-12-06, AAK still leads on:

- **A public CVE-to-rule ledger.** None of the peer READMEs read for the
  survey publishes a CVE-to-detection latency.
- **Supply-chain depth among scanners.** Dependency advisories from OSV and
  NVD for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and Swift
  plus a malicious-release feed, read
  offline. Ramparts and SkillSpector query OSV online, Cisco mcp-scanner
  covers Python dependencies, and Aguara checks malicious releases but not
  CVEs.
- **Compliance mapping.** The OWASP Agentic, MCP and Skills Top 10 plus
  <!-- framework-count:total -->15<!-- /framework-count --> regulatory
  frameworks. Microsoft AGT maps four (OWASP Agentic, NIST AI RMF, EU AI Act,
  SOC 2), AgentShield three (SOC 2, PCI DSS 4.0, ISO 27001), Akto four (MITRE
  ATLAS, CIS, FedRAMP, CMMC). No peer read maps regional or US-state law.
- **Output formats.** SARIF, CycloneDX SBOM and AI-BOM, a CycloneDX 1.7 CBOM
  and OpenVEX. No peer README read mentions OpenVEX or a CBOM.
- **Published accuracy with intervals.** MCPTox recall, a false-positive slice
  and a determinism benchmark, each with its method. Only Cisco
  `skill-scanner` publishes comparable recall and false-positive figures.
- **A2A agent cards and MCP server cards.** Only Cisco `a2a-scanner`, a
  separate tool with no push since 2026-04-16, overlaps.

Offline, deterministic runs are no longer a lead in general: Aguara,
AgentShield, SkillSpector with `--no-llm`, Cisco's YARA-only mode and
MCP-Shield run that way too. They are a lead against Snyk Agent Scan (token,
service-side analysis) and Tencent A.I.G (needs an LLM key). The gaps are in
[What we are NOT better at](#what-we-are-not-better-at) above.

---

## Feature matrix vs the OSS scanners

_Merged here from `docs/comparison.md` in v0.3.86. The two columns this table
used to carry beside Snyk were replaced on 2026-12-06: `mcp-scan` is Snyk Agent
Scan's former name, and `HeadyZhang/agent-audit` was not in the 2026-12-06
survey, so its cells could not be re-checked. Cisco mcp-scanner and Ramparts
are the two head-on tools that survey found closest to this one._

### AgentAuditKit vs Competitors

| Feature | AgentAuditKit | Snyk Agent Scan | Cisco mcp-scanner | Ramparts | Microsoft AGT |
|---------|:---:|:---:|:---:|:---:|:---:|
| **Rules** | <!-- rule-count:total -->781<!-- /rule-count --> | 20 codes (v0.5.x) / 15 risks (v0.6+), counted 2026-09-16 [†](#snyk-rule-count) | YARA, LLM and Cisco API analyzers; count not stated | 52 YARA patterns plus an LLM pass | N/A (runtime) |
| MCP config scanning | Yes | Yes | Yes | Yes | Partial (discovery) |
| Live server tool listing | No | Yes (after consent) | Yes | Yes (HTTP, SSE, stdio) | Yes (gateway) |
| Hook and plugin scanning | Yes | Partial (finds plugins; hook content not scanned) | No | Partial (hooks in agent configs) | Not stated |
| Skill (SKILL.md) scanning | Yes | Yes | No (separate `skill-scanner`) | Yes | Not stated |
| Tool poisoning detection | Yes (rules; opt-in LLM) | Yes (service-side) | Yes (YARA, LLM, Cisco API) | Yes (YARA and LLM) | Yes (gateway) |
| Tool pinning / rug pull | Yes | Not in current README | No | Yes (baseline fingerprints) | Partial (drift monitoring) |
| Toxic flows across tools | Yes | Yes | Partial (data flow inside server source) | Partial (cross-origin) | Not stated |
| Server source analysis | Partial (Python data flow; TS/JS and Rust pattern matching) | No | Yes (10 languages) | Partial (YARA on bundled scripts) | No |
| A2A agent cards | Yes | Not stated | No (separate `a2a-scanner`) | Not stated | Not stated |
| Dependency CVEs | Yes (OSV and NVD, offline) | No | Partial (Python, via pip-audit) | Yes (OSV, online) | No |
| Malicious packages | Yes (offline feed) | Partial (skills only) | Yes (sandboxed analysis) | Yes (OSV `MAL-` records) | Partial (typosquatting) |
| Secret exposure scanning | Yes | Partial (skills only) | No | Yes | No |
| Machine-wide agent discovery | Partial (`discover`) | Yes | Yes | Yes (6 clients) | Yes |
| Runtime hooks in coding agents | No | Yes (Agent Guard) | No | No | Yes (plugins for 4 agents) |
| Runtime proxy | Partial (logs, never blocks) | No | No | No | Yes |
| Runs as an MCP server | No | No | No | Yes | Partial |
| OWASP Agentic Top 10 | 10/10 | Not advertised | Not stated (maps Cisco's AITech taxonomy) | Not stated | Claims 10/10 (badge: 7 full, 3 partial) |
| OWASP MCP Top 10 | 10/10 | Not advertised | Not stated | Yes (also AST01-AST10) | Not stated |
| Compliance frameworks | <!-- framework-count:total -->15<!-- /framework-count --> | 0 | 0 | 0 | 3 (NIST AI RMF, EU AI Act, SOC 2) |
| SARIF output | Yes | No (JSON, text) | No | Yes | Not stated |
| CI integration | Yes (Action, pre-commit, GitLab template, Docker) | Partial (`--ci` flag, no Action) | Yes | Partial (exit codes, SARIF) | Yes (reusable Action) |
| Offline, no account, by default | Yes | No | Yes (YARA-only or static JSON) | Partial (YARA local, OSV online) | Not stated |
| Published accuracy numbers | Yes | No | Not stated | No | Partial (benchmark folder, no results) |
| Auto-fix mode | Partial (mechanical fixes; `suggest --auto-pr`) | No | Partial (`--fix` for Python dependencies) | No | Not stated |
| IDE extension | Partial (VS Code and Zed, built from source, not on a marketplace) | No | Separate IDE scanner on the VS Code Marketplace | No | Yes (`agent-os-vscode`) |
| License | Apache-2.0 | Apache-2.0 client | Apache-2.0 | Apache-2.0 | MIT |

AAK itself needs only click and PyYAML (plus tomli before Python 3.11); every
other dependency is an optional extra.

<a id="snyk-rule-count"></a>† **Snyk Agent Scan, counted on 2026-09-16 and not
re-counted on 2026-12-06; the two numbers are not the same kind of thing as
AAK's.** This cell used to say `~15` with no source recorded. Counting method,
so the next person can re-run it: `snyk/agent-scan` ships two version lines and
documents each separately.
[`docs/issue-codes.md`](https://github.com/snyk/agent-scan/blob/main/docs/issue-codes.md)
enumerates **20** distinct v0.5.x issue codes (5 `E###` + 15 `W###`, deduplicated
from the heading badges) across five families;
[`docs/risks.md`](https://github.com/snyk/agent-scan/blob/main/docs/risks.md)
names **15** v0.6-and-later risk indicators. So the old `~15` was roughly right
for one of the two lines and unsourced and ambiguous between them.

Read the row with that caveat rather than as a score. A Snyk issue code is a
family (`W015 Untrusted content detected`); an AAK rule ID is one detection
with its own remediation and framework mapping, so the two counts do not
compare. The detection logic is also not in the repository to inspect:
`src/agent_scan/` is discovery adapters, a CLI, an MCP client, API models and
redaction, and the README's
["Analysis and Validation"](https://github.com/snyk/agent-scan#how-it-works)
says analysis runs through the Agent Scan API. The codes are the published
surface of a service, not a rule set you can read, fork or diff.

### When to Use Each

- **AgentAuditKit**: static and config scanning across MCP configs, hooks, skills, A2A cards and dependencies in one offline tool, with compliance evidence, pin/verify and a CVE-to-rule ledger.
- **Snyk Agent Scan**: the broadest agent and skill discovery in the category, free and Apache-2.0, actively developed (3,314 stars and a last push on 2026-12-04; v0.7.2 released 2026-12-01). It enumerates agents across system, user, project and extension scope, lists live servers' tools after consent, adds Agent Guard hooks for Claude Code, Cursor, Codex and Copilot, and has a background MDM mode that reports to a Snyk Evo instance. It wants a `SNYK_TOKEN`, sends component data to its API for analysis, and its free tier has a daily limit. Reach for it when coverage breadth and fleet monitoring are the job. AAK's argument against it is deterministic reproducibility, the compliance-evidence stack, the public CVE-to-rule ledger, the signed rule bundle and the pin/verify drift primitive, not breadth of detection.
- **Cisco mcp-scanner**: deep analysis of MCP server source in 10 languages with data flow and an LLM alignment check, YARA and Cisco AI Defense analyzers, and live server checks. Skills and A2A cards are separate Cisco tools.
- **Ramparts**: live checks over HTTP, SSE and stdio, YARA plus an LLM pass, baseline fingerprints of configs, tools and skills, OSV lookups for `npx`/`uvx` servers, SARIF, and an MCP server mode.
- **Microsoft AGT**: runtime policy enforcement, an MCP gateway and hooks into coding agents.

These tools are complementary. Use AgentAuditKit alongside runtime tools for defense-in-depth.

---

## GitLab Agentic SAST 18.11 (2026-04-17)

_Merged here from `docs/comparison-gitlab-agentic-sast.md` in v0.3.86._

GitLab 18.11 (2026-04-17) shipped Agentic SAST behind the Ultimate
tier. This is a no-marketing, dated-source comparison so AAK
consumers can pick the right tool for their stack.

| Dimension | AgentAuditKit | GitLab Agentic SAST 18.11 |
|---|---|---|
| License | Apache-2.0, OSS | Proprietary, Ultimate-tier paywall |
| Distribution | PyPI, GitHub Action, GHCR image; VS Code and Zed extensions built from source, not on a marketplace | GitLab CI / Premium offering only |
| Rule count | <!-- rule-count:total -->781<!-- /rule-count --> | Not publicly disclosed |
| OWASP Agentic Top 10 mapping | Per-rule, public JSON manifest | Claimed; mapping not published |
| MCP Top 10 mapping | Per-rule | Not advertised |
| AICM (CSA) mapping | Yes | Not advertised |
| Out-of-band corpus refresh | `aak corpus update` (SHA-256 pinned, not signed) | No equivalent; rules ship on product release cadence |
| SARIF diff (regression-only gating) | `aak diff --baseline ... --current ...` | Not advertised |
| VS Code extension | Source only (not published) | No |
| PR-title indirect prompt injection | AAK-PRTITLE-IPI-001 (CVSS 9.4) | Not advertised in 18.11 changelog |
| MCP function-hijacking detection | AAK-MCP-FHI-001 (arXiv 2604.20994) | Not advertised |
| Atlassian MCP CVEs | AAK-MCP-ATLASSIAN-CVE-2026-27825/27826 | Generic SAST may catch; no per-CVE rule |
| Sigstore-attested releases | Yes | Not applicable |
| Self-scan / dogfood gate | `.github/workflows/self-scan.yml` (PR-blocking) | Not applicable to a managed product |

### Where GitLab is genuinely stronger

- **DAST + IAST integration**: GitLab integrates SAST + DAST + IAST in
  one pipeline. AAK is SAST + supply-chain only.
- **Multi-tenant org-level dashboards**: GitLab's Vulnerability Reports
  aggregate across the org. AAK ships SARIF; consumers wire their own
  dashboard.
- **Ecosystem coverage**: GitLab's traditional SAST has rule packs for
  ~30 languages. AAK targets the agent / MCP slice specifically.

### Where AAK is genuinely stronger

- **Corpus updates between releases**: `aak corpus update` refreshes the
  payload corpora from a SHA-256-pinned manifest, so new threat data does not
  wait for a product release.
- **PR-title IPI rule**: AAK-PRTITLE-IPI-001 covers the Comment-and-Control
  class (CVSS 9.4, disclosed 2026-04-25).
- **MCP function-hijacking rule**: AAK-MCP-FHI-001 covers the BFCL FHI class
  (arXiv 2604.20994, 2026-04-23, 70-100% attack success rate in the paper).
- **Free + OSS**: No tier paywall, no per-seat licensing.
- **SARIF regression gating**: `aak diff` lets PR-blocking workflows
  gate on `newly_introduced` only, so an existing backlog does not block
  every PR.

### Sources

- GitLab 18.11 release announcement: https://www.helpnetsecurity.com/2026/04/17/gitlab-18-11-agentic-ai/
- AAK v0.3.8 release notes: ../releases/v0.3.8.md
- OWASP Agentic Top 10: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/

Reviewed 2026-12-06 (the date at the top of this page). Only the AgentAuditKit
column was re-checked that day; the GitLab column describes the 18.11 release
of 2026-04-17 and has not been re-run against a later GitLab version.
