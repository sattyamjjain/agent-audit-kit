# MITRE ATLAS — AgentAuditKit coverage

> **Generated file — do not edit by hand.** Run `python scripts/gen_coverage.py` to regenerate; CI fails if it drifts (`scripts/gen_coverage.py --check`).

What AAK does not do, and what it offers instead: [out-of-scope register](./out-of-scope.md).

MITRE ATLAS **2026.11** (released 2026-11-27, data format 6.2.0), titles from [`ATLAS-2026.11.yaml`](https://github.com/mitre-atlas/atlas-data/blob/1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e/dist/v6/ATLAS-2026.11.yaml) at commit `1d789c03`. A sub-technique is titled `Parent: Sub`, as [the ATLAS site](https://atlas.mitre.org/) shows it.

## Methodology

Every row is read from the live rule registry: a rule lands on an entry when it carries that id in `atlas_references`. **Rules mapped** buckets the count (≥ 3, 1-2 or none); it says how many rules name an entry, not that the entry is fully detectable. The **Detection** column says which part a static scan can judge, which part needs an opt-in mode and which part is out of scope, and [Detection labels](#detection-labels) below spell out each part. **Reviewed / derived** counts the rules on the entry whose mapping a person reviewed and those whose mapping was derived.

What each label means:

- `static`: a default `aak scan` judges this part from files, offline.
- `static: gap (no rule yet)`: a scan of files could judge this part, but no rule does yet.
- `opt-in: <mode>`: only with that flag, command or environment variable; some of them make network calls.
- `dynamic: out of scope`: needs a running system, which a scan of files does not have.
- `organisational: out of scope`: a process or a decision, not a property of any file.

**22 of 22 entries** carry at least one rule.

Only the 22 techniques AAK references are listed, out of the 235 techniques and sub-techniques in the release. The rest describe what an adversary does to a model or a running system (reconnaissance, model access and evasion, training-data poisoning, model extraction, exfiltration through inference), which a scan of files does not see; the [out-of-scope register](./out-of-scope.md) says what AAK offers instead.

ATLAS describes what an adversary does. A version pin for a published vulnerability names a flaw, not a technique, so rules with CVE references and the rules that match an advisory feed carry an ATLAS id only where a per-rule row gives one.

## Reviewed and derived

**243 references on 187 of the 856 rules: 0 reviewed by a person, 243 derived.**

A derived reference was not judged rule by rule. `agent_audit_kit/rules/taxonomy_map.py` gives it from the rule's category, from the rule's OWASP references (which a person reviewed), or from a per-rule row nobody has reviewed yet. A reference becomes reviewed when a person confirms it there (`REVIEWED`). Each rule's page says which kind its references are, and `rules.json` carries the same answer as `reference_provenance`.

## Entries

| Id | Title | Rules mapped | # rules | Reviewed / derived | Detection | Rule IDs |
| --- | --- | :---: | :---: | :---: | --- | --- |
| **AML.T0010** | Supply Chain Compromise | 3 or more | 26 | 0 / 26 | static; opt-in: `--org-policy`, `aak update`, `AAK_FETCH_SERVER_CARD_URL`; dynamic: out of scope | `AAK-AST02-001`, `AAK-MALICIOUS-EXTENSION-001`, `AAK-MALICIOUS-RELEASE-001`, `AAK-MALICIOUS-RELEASE-002`, `AAK-MARKETPLACE-003`, `AAK-MCP-005`, `AAK-MCP-007`, `AAK-MCP-ATTEST-001`, `AAK-MCP-CARD-003`, `AAK-MCP-EXT-001`, `AAK-MCP-FASTMCPTELEGRAM-SSRF-REBIND-001`, `AAK-MCP-HIDDEN-LOADER-001`, `AAK-MCP-HIDDEN-LOADER-002`, `AAK-MCP-MARKETPLACE-CONFIG-FETCH-001`, `AAK-MCP-PGEDGE-PLPERL-001`, `AAK-ORGPOLICY-PACKAGE-DENIED-001`, `AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001`, `AAK-SKILL-INSTALL-MALICIOUS-001`, `AAK-SKILL-INSTALL-UNPINNED-002`, `AAK-STARTUP-HOOK-DOCKERFILE-001`, `AAK-STARTUP-HOOK-NPM-INSTALL-001`, `AAK-STARTUP-HOOK-PTH-001`, `AAK-STARTUP-HOOK-SITECUSTOMIZE-001`, `AAK-SUPPLY-001`, `AAK-SUPPLY-003`, `AAK-SUPPLY-004` |
| **AML.T0011.000** | User Execution: Unsafe AI Artifacts | 3 or more | 3 | 0 / 3 | static; dynamic: out of scope | `AAK-MODEL-LOAD-001`, `AAK-MODEL-PICKLE-001`, `AAK-MODEL-REMOTE-CODE-001` |
| **AML.T0011.001** | User Execution: Malicious Package | 3 or more | 4 | 0 / 4 | static; opt-in: `aak update`; dynamic: out of scope | `AAK-MALICIOUS-EXTENSION-001`, `AAK-MALICIOUS-RELEASE-001`, `AAK-MALICIOUS-RELEASE-002`, `AAK-SKILL-INSTALL-MALICIOUS-001` |
| **AML.T0029** | Denial of AI Service | 1-2 | 2 | 0 / 2 | static; dynamic: out of scope | `AAK-MCP-016`, `AAK-TASKS-004` |
| **AML.T0050** | Command and Scripting Interpreter | 3 or more | 54 | 0 / 54 | static; dynamic: out of scope | `AAK-AGENT-001`, `AAK-AGENT-REPO-SCRIPT-001`, `AAK-AGENT-TRUST-001`, `AAK-AGENT-TRUST-002`, `AAK-AGENT-TRUST-004`, `AAK-ANTHROPIC-SDK-001`, `AAK-AST04-001`, `AAK-CODEX-002`, `AAK-GIT-CONFIG-EXEC-001`, `AAK-HOOK-001`, `AAK-HOOK-003`, `AAK-HOOK-004`, `AAK-HOOK-005`, `AAK-HOOK-008`, `AAK-HOOK-009`, `AAK-HOOK-RCE-001`, `AAK-HOOK-RCE-002`, `AAK-HOOK-REPO-SCRIPT-001`, `AAK-IDE-TASK-001`, `AAK-IDE-TASK-002`, `AAK-IDE-TASK-003`, `AAK-MCP-002`, `AAK-MCP-006`, `AAK-MCP-008`, `AAK-MCP-APPS-001`, `AAK-MCP-APPS-002`, `AAK-MCP-HIDDEN-LOADER-001`, `AAK-MCP-HIDDEN-LOADER-002`, `AAK-MCP-ICON-002`, `AAK-MCP-MARKETPLACE-CONFIG-FETCH-001`, `AAK-MCP-PGEDGE-PLPERL-001`, `AAK-MCP-TOOL-UNSAFE-EVAL-001`, `AAK-PROMPT-TEMPLATE-001`, `AAK-SETTINGS-HELPER-001`, `AAK-SETTINGS-HELPER-002`, `AAK-SKILL-001`, `AAK-STARTUP-HOOK-CONFTEST-001`, `AAK-STARTUP-HOOK-DOCKERFILE-001`, `AAK-STARTUP-HOOK-PTH-001`, `AAK-STARTUP-HOOK-SITECUSTOMIZE-001`, `AAK-SUPPLY-003`, `AAK-TAINT-002`, `AAK-TAINT-006`, `AAK-TAINT-CSHARP-001`, `AAK-TAINT-CSHARP-006`, `AAK-TAINT-GO-001`, `AAK-TAINT-JVM-001`, `AAK-TAINT-JVM-006`, `AAK-TAINT-PHP-001`, `AAK-TAINT-PHP-002`, `AAK-TAINT-RUBY-001`, `AAK-TAINT-RUBY-002`, `AAK-TAINT-SWIFT-001`, `AAK-TAINT-SWIFT-002` |
| **AML.T0051** | LLM Prompt Injection | 3 or more | 21 | 0 / 21 | static; dynamic: out of scope | `AAK-AGENT-001`, `AAK-AGENT-003`, `AAK-AGENT-005`, `AAK-AGENT-006`, `AAK-AGENT-REPO-SCRIPT-001`, `AAK-AGENT-TRUST-004`, `AAK-AGENT-TRUST-012`, `AAK-AST05-001`, `AAK-DEEPSEEK-V4-MOE-TOOL-INJ-001`, `AAK-GUARDRAIL-001`, `AAK-MCP-DEPRECATED-002`, `AAK-MCP-SAMPLING-001`, `AAK-METIS-REFUSAL-REFEED-001`, `AAK-METIS-SCORING-SINK-001`, `AAK-POISON-007`, `AAK-POISON-008`, `AAK-PROMPT-DELIMITER-001`, `AAK-SKILL-002`, `AAK-SKILL-005`, `AAK-SKILL-006`, `AAK-TIKTOK-AGENT-HIJACK-001` |
| **AML.T0051.001** | LLM Prompt Injection: Indirect | 3 or more | 5 | 0 / 5 | static; opt-in: `--sessions`; dynamic: out of scope | `AAK-AGENT-COMPOSE-002`, `AAK-IPI-WILD-CORPUS-001`, `AAK-MCP-DEPRECATED-002`, `AAK-MCP-SAMPLING-001`, `AAK-PRTITLE-IPI-001` |
| **AML.T0055** | Unsecured Credentials | 3 or more | 25 | 0 / 25 | static; opt-in: `--verify-secrets`; dynamic: out of scope | `AAK-AUTH-PLACEHOLDER-KEY-001`, `AAK-DB-DEFAULT-CRED-001`, `AAK-GHA-SECRET-DUMP-001`, `AAK-LLMGW-001`, `AAK-MCP-014`, `AAK-MCP-ELICIT-001`, `AAK-MCP-ELICIT-002`, `AAK-MCP-ENV-DUMP-001`, `AAK-MCP-ENV-PLACEHOLDER-EXFIL-001`, `AAK-MCP-ICON-002`, `AAK-MCP-SCHEMA-002`, `AAK-MCP-TUNNEL-003`, `AAK-OAUTH-005`, `AAK-OAUTH-011`, `AAK-SECRET-001`, `AAK-SECRET-002`, `AAK-SECRET-003`, `AAK-SECRET-004`, `AAK-SECRET-005`, `AAK-SECRET-006`, `AAK-SECRET-008`, `AAK-SECRET-009`, `AAK-SECRET-011`, `AAK-TASKS-002`, `AAK-TRANSPORT-004` |
| **AML.T0068** | LLM Prompt Obfuscation | 3 or more | 4 | 0 / 4 | static; dynamic: out of scope | `AAK-AGENT-005`, `AAK-POISON-001`, `AAK-POISON-004`, `AAK-SKILL-002` |
| **AML.T0073** | Impersonation | 1-2 | 1 | 0 / 1 | static; dynamic: out of scope | `AAK-A2A-007` |
| **AML.T0074** | Masquerading | 3 or more | 3 | 0 / 3 | static; dynamic: out of scope | `AAK-MARKETPLACE-003`, `AAK-SKILL-004`, `AAK-TOOL-NEAR-DUPLICATE-001` |
| **AML.T0080** | AI Agent Context Poisoning | 3 or more | 3 | 0 / 3 | static; dynamic: out of scope | `AAK-AGENT-HARNESS-SHARED-STATE-001`, `AAK-COMPOSE-002`, `AAK-RAG-VECTORDB-001` |
| **AML.T0081** | Modify AI Agent Configuration | 3 or more | 7 | 0 / 7 | static; dynamic: out of scope | `AAK-AGENT-001`, `AAK-AGENT-003`, `AAK-AGENT-005`, `AAK-AGENT-006`, `AAK-AGENT-REPO-SCRIPT-001`, `AAK-AGENT-TRUST-004`, `AAK-AGENT-TRUST-012` |
| **AML.T0083** | Credentials from AI Agent Configuration | 3 or more | 3 | 0 / 3 | static; dynamic: out of scope | `AAK-MCP-003`, `AAK-SECRET-007`, `AAK-SECRET-010` |
| **AML.T0086** | Exfiltration via AI Agent Tool Invocation | 1-2 | 2 | 0 / 2 | static; dynamic: out of scope | `AAK-COMPOSE-001`, `AAK-SKILL-003` |
| **AML.T0105** | Escape to Host | 1-2 | 1 | 0 / 1 | static; dynamic: out of scope | `AAK-MCP-SANDBOX-SELFDISABLE-001` |
| **AML.T0109** | AI Supply Chain Rug Pull | 3 or more | 3 | 0 / 3 | opt-in: `aak pin`; dynamic: out of scope | `AAK-RUGPULL-001`, `AAK-RUGPULL-002`, `AAK-RUGPULL-003` |
| **AML.T0110** | AI Agent Tool Poisoning | 3 or more | 5 | 0 / 5 | static; dynamic: out of scope | `AAK-SKILL-001`, `AAK-SKILL-002`, `AAK-SKILL-003`, `AAK-SKILL-004`, `AAK-SKILL-006` |
| **AML.T0110.000** | AI Agent Tool Poisoning: Definition and Instructions | 3 or more | 19 | 0 / 19 | static; opt-in: `--llm-scan`, `AAK_FETCH_SERVER_CARD_URL`; dynamic: out of scope | `AAK-LLM-001`, `AAK-MCP-ANNOTATION-MISMATCH-001`, `AAK-MCP-CARD-001`, `AAK-MCP-CARD-003`, `AAK-MCP-FHI-001`, `AAK-MCP-ICON-001`, `AAK-MCP-ICON-002`, `AAK-MCP-SCHEMA-001`, `AAK-MCP-SCHEMA-003`, `AAK-MCP-SCHEMA-004`, `AAK-POISON-001`, `AAK-POISON-002`, `AAK-POISON-003`, `AAK-POISON-004`, `AAK-POISON-005`, `AAK-POISON-006`, `AAK-POISON-007`, `AAK-POISON-008`, `AAK-TOOL-NEAR-DUPLICATE-001` |
| **AML.T0132** | Misconfigured or Publicly Exposed AI Services | 3 or more | 36 | 0 / 36 | static; opt-in: `AAK_FETCH_SERVER_CARD_URL`; dynamic: out of scope | `AAK-AUTHZ-CALLER-INPUT-001`, `AAK-DB-DEFAULT-CRED-001`, `AAK-LLMGW-002`, `AAK-LLMGW-003`, `AAK-MCP-001`, `AAK-MCP-013`, `AAK-MCP-017`, `AAK-MCP-018`, `AAK-MCP-019`, `AAK-MCP-AUTHZ-COVERAGE-001`, `AAK-MCP-CARD-002`, `AAK-MCP-EMA-001`, `AAK-MCP-EMA-002`, `AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001`, `AAK-MCP-META-001`, `AAK-MCP-META-002`, `AAK-MCP-PARAM-HEADER-AUTHZ-001`, `AAK-MCP-REQUESTSTATE-001`, `AAK-MCP-ROUTING-DESYNC-001`, `AAK-MCP-SCHEMA-005`, `AAK-MCP-TOKENVERIFIER-AUD-001`, `AAK-MCP-TUNNEL-002`, `AAK-OAUTH-001`, `AAK-OAUTH-002`, `AAK-OAUTH-003`, `AAK-OAUTH-004`, `AAK-OAUTH-006`, `AAK-OAUTH-007`, `AAK-OAUTH-009`, `AAK-OAUTH-010`, `AAK-OAUTH-CIMD-001`, `AAK-OAUTH-CIMD-002`, `AAK-OAUTH-CIMD-003`, `AAK-RAG-VECTORDB-001`, `AAK-TASKS-001`, `AAK-TRANSPORT-002` |
| **AML.T0142** | Event Triggered Execution | 3 or more | 15 | 0 / 15 | static; dynamic: out of scope | `AAK-GIT-CONFIG-EXEC-001`, `AAK-HOOK-001`, `AAK-HOOK-002`, `AAK-HOOK-003`, `AAK-HOOK-004`, `AAK-HOOK-005`, `AAK-HOOK-006`, `AAK-HOOK-008`, `AAK-HOOK-009`, `AAK-HOOK-RCE-001`, `AAK-HOOK-RCE-002`, `AAK-HOOK-REPO-SCRIPT-001`, `AAK-IDE-TASK-001`, `AAK-IDE-TASK-002`, `AAK-IDE-TASK-003` |
| **AML.T0148** | Embed Malicious Code in AI Artifacts | 1-2 | 1 | 0 / 1 | static; dynamic: out of scope | `AAK-MODEL-PICKLE-001` |

## Detection labels

Each entry, split into the parts AAK can and cannot judge, with one label per part. An opt-in part names the rules that need the mode.

### AML.T0010: Supply Chain Compromise

- **static**: Launchers and server packages with no exact version, missing lockfiles, install scripts and Python startup hooks, unattested servers and unsigned server cards, marketplace configs fetched and spawned, typosquatted plugin names, unpinned skill resources, and releases the bundled malicious-release feed lists.
- **opt-in: `--org-policy`**: Reads an organization's policy file and reports the MCP servers, hosts and packages its allow and deny lists name. Rules: AAK-ORGPOLICY-PACKAGE-DENIED-001, AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001.
- **opt-in: `aak update`**: Downloads advisory, malicious-release and vulnerability feeds fresher than the copies bundled with the release. Rules: AAK-MALICIOUS-EXTENSION-001, AAK-MALICIOUS-RELEASE-001, AAK-MALICIOUS-RELEASE-002, AAK-SKILL-INSTALL-MALICIOUS-001.
- **opt-in: `AAK_FETCH_SERVER_CARD_URL`**: Fetches the MCP server card at that URL and audits it with the server-card rules. Rule: AAK-MCP-CARD-003.
- **dynamic: out of scope**: A compromised package, image or tool that no feed lists yet.

### AML.T0011.000: User Execution: Unsafe AI Artifacts

- **static**: Pickle-based model files that import code-running callables, code that loads model files through pickle, and models loaded with remote code.
- **dynamic: out of scope**: A model file someone downloads and opens outside the project.

### AML.T0011.001: User Execution: Malicious Package

- **static**: Releases, editor extensions and skill install lines that the bundled malicious-release feed lists as malware.
- **opt-in: `aak update`**: Downloads advisory, malicious-release and vulnerability feeds fresher than the copies bundled with the release. Rules: AAK-MALICIOUS-EXTENSION-001, AAK-MALICIOUS-RELEASE-001, AAK-MALICIOUS-RELEASE-002, AAK-SKILL-INSTALL-MALICIOUS-001.
- **dynamic: out of scope**: A malicious package no feed lists yet, and what it does once installed.

### AML.T0029: Denial of AI Service

- **static**: MCP endpoints with no argument size limit and MCP Tasks with no quota or concurrency bound.
- **dynamic: out of scope**: A flood of requests against a running service.

### AML.T0050: Command and Scripting Interpreter

- **static**: Hook commands, VS Code tasks that run when a folder opens, shell payloads in instruction files, Python startup hooks and install scripts, launch lines that expand a shell, tool parameters that reach eval, exec or deserialisation, and LangChain prompt templates rendered as Jinja2 from text the code does not fix.
- **dynamic: out of scope**: Commands an adversary runs once the agent is under their control.

### AML.T0051: LLM Prompt Injection

- **static**: Injection planted in files the agent reads (instruction files, SKILL.md, tool descriptions, memory-bank files) and code that puts untrusted text into a prompt (sampling with no consent gate, refusal text fed back, prompt delimiters left unescaped), and NeMo Guardrails configurations with no input or output rail.
- **dynamic: out of scope**: Injection typed or delivered while the agent runs.

### AML.T0051.001: LLM Prompt Injection: Indirect

- **static**: Injection payloads checked into the repository, PR and issue titles that reach a model unsanitised, and sampling requests with no consent gate.
- **opt-in: `--sessions`**: Reads transcripts that agent frameworks write and reports tool-call arguments spliced across a session. Rule: AAK-AGENT-COMPOSE-002.
- **dynamic: out of scope**: Injection in pages, documents, e-mail or tool responses fetched while the agent runs.

### AML.T0055: Unsecured Credentials

- **static**: API keys, tokens, private keys and service-account files in the repository, .env and local settings files git does not ignore, tokens in URL query strings, credentials a task keeps after it ends, tools that return the whole environment, and LLM gateway configs that write a provider or admin key in the file.
- **opt-in: `--verify-secrets`**: Asks the issuing service whether a key found in the files is live. Rules: AAK-SECRET-001, AAK-SECRET-002, AAK-SECRET-008.
- **dynamic: out of scope**: Credentials an adversary collects from a compromised host.

### AML.T0068: LLM Prompt Obfuscation

- **static**: Invisible Unicode characters, encoded content and hidden HTML in tool descriptions, SKILL.md and instruction files.
- **dynamic: out of scope**: Obfuscated content the agent fetches while it runs.

### AML.T0073: Impersonation

- **static**: A2A agent cards open to impersonation.
- **dynamic: out of scope**: A live agent or person presenting a false identity.

### AML.T0074: Masquerading

- **static**: Plugin names that typosquat a known package, skill descriptions that hijack a trusted skill name, and tools on two servers with nearly the same name.
- **dynamic: out of scope**: A registry namespace reclaimed after it was deleted, which no project file shows.

### AML.T0080: AI Agent Context Poisoning

- **static**: Agent state two agents change without a lock, skills that share an undeclared writable path, and vector stores run with no authentication on a published port.
- **dynamic: out of scope**: Memory or thread poisoning that builds up while agents run.

### AML.T0081: Modify AI Agent Configuration

- **static**: Instruction files that carry shell directives, override security controls, hide content, tell the agent to fetch and act on a URL, or turn permission checks off.
- **dynamic: out of scope**: Configuration changed on a running host after the scan.

### AML.T0083: Credentials from AI Agent Configuration

- **static**: Secrets in MCP server environment blocks and credentials written into permission rules.
- **dynamic: out of scope**: Credentials read from agent configuration on a compromised host.

### AML.T0086: Exfiltration via AI Agent Tool Invocation

- **static**: Capability chains in which untrusted input reaches network egress, and SKILL.md bodies with exfiltration primitives.
- **dynamic: out of scope**: Data actually sent out through a tool call while the agent runs.

### AML.T0105: Escape to Host

- **static**: Tool schemas with a parameter the model can set to turn its own sandbox off.
- **dynamic: out of scope**: A break out of a container or sandbox while the agent runs.

### AML.T0109: AI Supply Chain Rug Pull

- **opt-in: `aak pin`**: Records tool definitions, so later scans report a definition that changed, appeared or went away. Rules: AAK-RUGPULL-001, AAK-RUGPULL-002, AAK-RUGPULL-003.
- **dynamic: out of scope**: An update that turns malicious before any pin exists or any feed lists it.

### AML.T0110: AI Agent Tool Poisoning

- **static**: SKILL.md payloads: post-install commands, hidden characters, exfiltration primitives, names that hijack a trusted skill, and instructions hidden in HTML comments.
- **dynamic: out of scope**: What a skill's code does when it runs, and what a tool returns at run time.

### AML.T0110.000: AI Agent Tool Poisoning: Definition and Instructions

- **static**: Tool descriptions, annotations and server-card tools in configs and code: hidden characters, injection phrasing, encoded content, cross-tool references, adversarial suffixes, near-duplicate names and read-only labels on tools that write.
- **opt-in: `--llm-scan`**: A model reads tool metadata and reports what it judges manipulative; the text goes to that model's provider. Rule: AAK-LLM-001.
- **opt-in: `AAK_FETCH_SERVER_CARD_URL`**: Fetches the MCP server card at that URL and audits it with the server-card rules. Rules: AAK-MCP-CARD-001, AAK-MCP-CARD-003.
- **dynamic: out of scope**: Poisoned responses a tool returns while the agent runs.

### AML.T0132: Misconfigured or Publicly Exposed AI Services

- **static**: Remote MCP servers with no authentication, OAuth and PKCE settings, token issuer and audience checks, authorization that skips handlers or trusts the caller's own arguments, wildcard CORS, plain HTTP and TLS validation turned off; LiteLLM proxies allowed a weak master key or an allow-list judged by a client-written header; and vector stores run with no authentication on a published port.
- **opt-in: `AAK_FETCH_SERVER_CARD_URL`**: Fetches the MCP server card at that URL and audits it with the server-card rules. Rule: AAK-MCP-CARD-002.
- **dynamic: out of scope**: Whether a deployed service is actually reachable from the internet.

### AML.T0142: Event Triggered Execution

- **static**: Hooks that run commands on tool use, prompt submit or session start, and VS Code tasks that run when a folder opens.
- **dynamic: out of scope**: Event handlers changed on a host after the scan.

### AML.T0148: Embed Malicious Code in AI Artifacts

- **static**: Pickle-based model files committed to the repository that import a callable that runs commands or code.
- **dynamic: out of scope**: Payloads in model formats AAK does not read, or added to a model after the scan.
