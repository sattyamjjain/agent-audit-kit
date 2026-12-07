# What AgentAuditKit does not do

> **Generated file — do not edit by hand.** It is rendered from `OUT_OF_SCOPE` in `agent_audit_kit/output/coverage_boundaries.py`; run `python scripts/gen_coverage.py` to regenerate.

A scanner that claims to be complete has to say what it will not do. Each item below was considered and recorded rather than built. The OWASP coverage pages ([Agentic Top 10](./owasp-agentic-top10.md), [MCP Top 10](./owasp-mcp-top10.md), [Agentic Skills Top 10](./owasp-agentic-skills-top10.md)) and the pages for [MITRE ATLAS](./mitre-atlas.md), the [OWASP LLM Top 10](./owasp-llm-top10-2025.md), [CoSAI's MCP threats](./cosai-mcp-threats.md), [NIST AI 600-1](./nist-ai-600-1.md) and [CSA MAESTRO](./csa-maestro.md) label the matching part of each entry `dynamic: out of scope` or `organisational: out of scope`. What AAK offers instead is listed as it ships today; an item marked *Planned* is on the [roadmap](../roadmap.md), not in a release yet.

## A scan of files cannot judge it

| Item | Why it is not built | What AAK offers instead | Revisit when |
| --- | --- | --- | --- |
| Tool responses and fetched content that carry an injection while the agent runs (indirect prompt injection) | The payload arrives at run time, after any scan of files. | `aak proxy` logs MCP traffic for review; `--sessions` reads transcripts, though only for tool-call arguments spliced across a session. | Never as static rules. |
| Memory and thread poisoning across sessions (the run-time half of ASI06) | State builds up while agents run. Memory files themselves stay in scope. | Rules for shared agent state and undeclared writable paths; the instruction-file rules read Cline's and Kilo Code's memory-bank files. | — |
| Cascading failures, rogue agents and emergent multi-agent behaviour (ASI08, ASI10) | These are behaviours of running agents; a scan sees only the missing quota, scope or audit trail. | Rules for missing limits, delegation bounds and audit trails. | — |
| Consent fatigue, overreliance and URL-elicitation phishing in practice (ASI09) | They are about the interface and the person using it. | Rules for auto-approval and trust settings, and for client code that opens or fetches an elicitation URL before the user agrees. | — |
| Whether a remote server actually enforces authentication, TLS and rate limits | It needs a live endpoint. | `--probe-tls` (the key exchange only), `AAK_FETCH_SERVER_CARD_URL` (one server card) and `aak scan --live`, which lists a remote server's tools but sends no credential and does not test authentication or rate limits. | — |
| Network scanning for shadow MCP servers (the network half of MCP09) | It is network discovery, not file analysis. | Config rules, `--include-user-config`, `aak discover` (every client's user and machine-wide configs) and `aak scan --machine`, which scans them; MDM scripts and an osquery pack run them across a fleet, and `aak inventory merge` joins the results. | Device-management vendors ask for it. |
| Exfiltration or data destruction in practice, denial-of-wallet volume, live man-in-the-middle and session hijacking | They depend on what the model chooses at run time or on live traffic. | The composition and toxic-flow rules give a static upper bound; transport and limit rules cover the settings. | — |
| Model jailbreaks, training-data poisoning, model extraction and misinformation (the data half of OWASP LLM04, and LLM09) | They are model behaviour, not agent configuration. | Nothing for model behaviour. Code committed inside a pickle-based model file is a property of a file, and AAK-MODEL-PICKLE-001 reads it. | — |
| Skill isolation, registry scanning as a product, and organisational governance (AST06, AST08, AST09) | Runtime or organisational, as the Agentic Skills coverage page records. | The MCP Security Index keeps grading public servers. | — |

## It would change how AAK works

| Item | Why it is not built | What AAK offers instead | Revisit when |
| --- | --- | --- | --- |
| A hosted dashboard or fleet console | AAK runs offline and keeps results on the machine that ran it; a hosted service would change that, and it is a different product. | Reports written locally (JSON, SARIF, PDF, HTML, CSV, JUnit and GitLab SAST), the versioned `discover-v1` inventory that `aak discover --format json` writes, and `aak inventory merge`, which joins inventories from many machines into one CSV, HTML or JSON table. | Not planned. |
| A runtime gateway or proxy that blocks traffic | That is a separate product category, and gateways that enforce policy already exist. | `aak proxy` logs and inspects MCP traffic; it does not enforce. Pins and allow-lists could later be exported as gateway policy. | A gateway vendor asks to consume AAK policy. |
| Dynamic testing, red teaming and fuzzing | A scan runs no code from the project, and red-team tools already cover this. | `aak scan --live` lists a server's tools, prompts and resources after you consent to each server it starts, and never calls a tool. | Never as a core mode. |
| A hosted OAuth MCP server | It would end offline operation and add an attack surface. | `aak mcp serve`: AAK as a local MCP server over stdio, on your own machine, with no network use. | — |
| Instruction files that AAK writes into a project and an agent loads on every turn | They cost context on every turn and are an injection surface themselves. | `aak integrate` adds a one-sentence pointer to an instruction file only when you pass `--with instructions`. | — |

## Waiting on demand or on someone else

| Item | Why it is not built | What AAK offers instead | Revisit when |
| --- | --- | --- | --- |
| A check in Claude Code's InstructionsLoaded hook | Claude Code ignores that hook's exit code, so a check there cannot stop an instruction file from loading. | `aak scan` reads instruction files, and the config-gate hooks' session-start check reports their findings when a session opens. | Claude Code lets that hook block. |
| AAK publishing its own A2A agent card or endpoint | There is no sign of demand; scanning other agents' cards stays in scope. | A2A rules for cards and their signatures, extended cards, push notifications, transport and tokens. | An orchestrator asks for A2A-callable security agents. |
| Agent commerce protocols (AP2, UCP, ACP), AG-UI, OpenAI Apps SDK widget rules and voice agents | Repositories rarely commit them, and most of their risk is at run time. | MCP rules still apply to their servers. | Repositories start committing mandates, profiles or widget CSPs. |
| CSAF VEX and the SPDX 3.0 AI profile | There is no sign that buyers ask a static scanner for them. | OpenVEX (`aak vex`) and CycloneDX (`aak sbom`). | A buyer asks (SPDX 3.0 first). |
| Reproducible builds, long-term-support branches and foundation membership | They are rare for Python tools, and the last two need more than one maintainer. | Each release's rule bundle and SBOMs are signed with Sigstore, the wheel, the sdist and the image carry SLSA v1 Build L3 provenance (`docs/verify.md`), and `docs/trust/versioning.md` says what an upgrade can change. | A second maintainer joins. |
| A JetBrains-specific plugin, and plugins for Windsurf, Cline or Roo Code | Agents that speak ACP bring skills and MCP into JetBrains IDEs, and no plugin program was found for the others. | AAK keeps reading these clients' files, and its local MCP server (`aak mcp serve`) works in any of them that loads MCP servers. | A plugin program appears. |
| Native EDR plugins, apt and yum repositories, CodeClimate and SonarQube formats | Niche for this audience. | JSON, SARIF, JUnit, GitLab SAST, CSV and HTML output; standalone binaries for Linux, macOS and Windows on each GitHub release; MDM scripts and an osquery pack for fleet inventory. *Planned:* Homebrew, Scoop and winget packages, which the release workflow writes and which open once their repositories and listings exist. | Demand appears. |
| Registry submission hooks or a GitHub App | Speculative until the MCP Registry offers a check API. | The MCP config, transport and tool-description rules read a publisher's MCP Registry `server.json`, so a server can be checked before it is submitted. | The registry publishes a hook. |
| NIST COSAIS agent overlays | Not published yet. | A watch item. | Publication. |
