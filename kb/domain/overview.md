# Overview

AgentAuditKit (AAK) is Sattyam Jain's open-source security scanner for AI agents that use MCP.
He calls it "the npm audit for AI agents". It reads the files that decide which tools an agent
runs and which instructions it obeys, and flags problems before the agent acts on them. It is
Apache-2.0, solo-maintained, and runs offline.

## What it is for

An AI coding agent now does what a handful of files tell it. MCP configs launch servers through
`npx` or `uvx`, or point at remote endpoints. Settings files grant permissions. Hooks, skills and
plugins run code. Instruction files such as `CLAUDE.md` and `AGENTS.md` steer the model. A bad
line in any of them is a supply-chain or permission problem the developer rarely looks at.

AAK reads those files, the dependencies and container images they launch, the CI workflows
around them, and the source of MCP servers. It matches what it finds against its rules and
against offline feeds of known-vulnerable and malicious releases.

A finding means "the file says X". It never means "the server is exploitable". Whatever a
static read cannot see is written down, not guessed
([why](../decisions/2026-12-05-outward-claims-only-provable.md)).

## Who it serves

- **Developers and teams using coding assistants** (Claude Code, Codex, Cursor, Copilot, Gemini
  and others). They want CI, a pre-commit hook or the assistant itself to stop a bad config.
- **Security and platform teams.** They want SARIF in code scanning, baselines and waivers, an
  org-wide policy, and an inventory of what is installed on each machine.
- **Auditors and procurement buyers.** They want compliance evidence (EU AI Act, SOC 2,
  ISO 42001, NIST AI RMF, NSA MCP guidance, RBI model-risk guidance and others), a public
  CVE-to-rule ledger, identical results on every run, a signed rule bundle, and SBOM, CBOM and
  OpenVEX output.

Many teams run AAK with `--ci`, which fails the build on any HIGH finding. A HIGH rule that fires
on healthy repos gets the tool switched off. That is why rules that read free text stay out of
build gates until their precision is published (see "held rule" in the
[glossary](glossary.md)).

## How AAK makes its case

- **Measured, honest claims.** Every published number has a generator, a check that it is
  current, and its denominator. Confidence intervals are printed even when they look bad. A
  pending adjudication states no rate. A rule's text says what it reads and where it stops, with
  a fixture behind each limitation. Adding a CVE to a rule is a public coverage claim, so it is
  measured on a fixture first. Claiming coverage that does not exist is the worst mistake this
  project can make ([why](../decisions/2026-12-05-outward-claims-only-provable.md)).
- **Fix the class, not the instance.** A work order names a gap through one trigger CVE. The fix
  closes the whole class of miss. "One hand pin per server is not the fix."
- **Take outside criticism seriously.** Issue #771 is the model: measure the problem on the
  reporter's own data, fix it, re-measure in public, admit what is still wrong, and credit the
  reporter by name.
- **Speed without a promise it might break.** The old public 48-hour CVE-to-rule SLA slipped and
  was retired. AAK now publishes a CVE-to-rule ledger with its measured latency
  ([cve-dispositions](../areas/cve-dispositions.md)).
- **Coordinated disclosure.** The MCP Security Index publishes a server's rule ids only 90 days
  after a recorded private notice to its maintainer. Studies of third-party servers publish
  totals only, and Sattyam decides whether any per-server note is sent
  ([benchmarks-and-research](../areas/benchmarks-and-research.md)).
- **Offline, no account, no telemetry, no model in the loop.** Network use is opt-in, and a
  scanned repository must never be able to switch it on. The one default exception is the GitHub
  Action, which refreshes the feeds before it scans.

## How it earns

AAK stays open source. There is no paid SaaS and no enterprise tier. The commercial offer is the
free tool plus paid services from the author: audits, custom rules, rollout help and support.
Fixes and rules stay free ([why](../decisions/2026-06-13-stay-open-source-no-paid-saas.md)).

Positioning: AAK is the static partner to runtime gateways, not their rival. "Catch it in the
pull request, enforce it at the gateway, and show the auditor both."

Where AAK lags, and outward text says so before a buyer does: one maintainer, a small community,
no hosted dashboard, no SLA or commercial support, no runtime enforcement, limited semantic
detection without a model, and thin precision denominators. A rule count is not a quality
measure, and many rules are CVE version pins that overlap with dependency scanners.

## The product's shape

- **The CLI** `aak` (an alias of `agent-audit-kit`), installed from PyPI, with optional extras
  for tree-sitter data flow, Sigstore verification and PDF reports
  ([scan-and-outputs](../areas/scan-and-outputs.md)).
- **The rule registry and the scanners** that produce findings
  ([rule-registry](../areas/rule-registry.md), [scanners](../areas/scanners.md)).
- **CVE pins and the ledger**, fed by a CVE watcher that files issues
  ([cve-dispositions](../areas/cve-dispositions.md)), and **offline feeds** of advisories,
  malicious releases and CISA's exploited list, bundled with each release and refreshed by
  `aak update` ([advisory-feeds](../areas/advisory-feeds.md)).
- **Machine inventory**: `aak discover` and `aak scan --machine` read every assistant's user and
  system configs ([machine-discovery](../areas/machine-discovery.md)).
- **Delivery into other tools**: the GitHub Action, an agent plugin and skills, a local MCP server
  (`aak mcp serve`), config-gate hooks, VS Code and Zed extensions, and CI templates
  ([integrations](../areas/integrations.md)).
- **Opt-in network modes**: `--live` lists a running server's tools after consent, `aak proxy`
  logs MCP traffic, plus `--llm-scan` and `--probe-tls`
  ([runtime-and-live](../areas/runtime-and-live.md)).
- **Releases**: one planned release a month from `main`, cut in the first week, to PyPI, GHCR,
  standalone binaries and package managers, signed and verified. A patch goes out between cuts
  only for a security fix in AAK, a KEV-listed or CRITICAL disposition, or a bug that breaks
  scanning, the Action or installation
  ([why](../decisions/2026-12-19-monthly-release-cadence.md)). A minor release only when a default
  changes or a deprecated surface goes ([releases](../areas/releases.md)).
- **Generated surfaces**: counts, the About text, coverage pages and the docs site, all held to
  the registry by checks ([counts-and-generated-pages](../areas/counts-and-generated-pages.md)).
- **Published research**: the State of MCP report (a census of public MCP configs), the MCP
  Security Index, the false-positive benchmark, MCPTox recall and the PQC precision receipts
  ([benchmarks-and-research](../areas/benchmarks-and-research.md)).
- **CI and repo rules** that guard all of the above
  ([ci-and-repo-governance](../areas/ci-and-repo-governance.md)).

## Where the work comes from

- Sattyam's daily work orders, pasted into the session ([people](people.md)).
- `cve-response` issues the CVE watcher files. Any open one blocks the next release until it is
  disposed or deferred with a date.
- Reports from outside users, and requests ForMe relays.
- The completeness audit of 6 Dec 2026. It judged AAK about 48% complete against that day's
  market: detection led every peer compared, while install, delivery and trust lagged. Sattyam
  had the whole plan built, and it shipped as 0.7.0 on 7 Dec 2026
  ([scope](../decisions/2026-12-06-completeness-build-scope.md)). That build is closed.
- The programme order of 19 Dec 2026, in force until 31 Mar 2027. Proof, trust and distribution
  come first: a truth pass on every public claim, accuracy on corpora AAK did not build, a test
  that a scan runs nothing from the tree it scans, and room for a second maintainer. No new
  command, output format, compliance framework, CI template, editor integration or agent
  platform is added unless the order names it or an outside user asks for it in an issue
  ([why](../decisions/2026-12-19-programme-q1-2027-proof-before-features.md)). The order and its
  ledger are kept in the session notes; `docs/roadmap.md` publishes the plan.

## What AAK will not do

A scanner that claims to be complete has to say what it will never do. The out-of-scope register
lists each such item with the reason, what AAK offers instead, and when to revisit. Examples: a
hosted dashboard, an enforcing gateway, red teaming, and judging run-time behaviour such as
injected tool responses ([why](../decisions/2026-12-06-out-of-scope-register.md)). The live list
is `docs/coverage/out-of-scope.md`.
