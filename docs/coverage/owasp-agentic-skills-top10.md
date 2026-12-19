# OWASP Agentic Skills Top 10 — AgentAuditKit coverage leaderboard

> **Generated file — do not edit by hand.** Run `python scripts/gen_coverage.py` to regenerate; CI fails if it drifts (`scripts/gen_coverage.py --check`).

What AAK does not do, and what it offers instead: [out-of-scope register](./out-of-scope.md).

## Methodology

Every row is derived from the live AAK rule registry (`agent_audit_kit/rules/builtin.py`): a rule lands in a category iff it declares that category in its OWASP references. **Rules mapped** buckets that count (≥ 3, 1-2 or none). The rule count says how many rules map to an entry, not that the entry is fully detectable; the **Detection** column says which part a static scan can judge, which part needs an opt-in mode and which part is out of scope, and [Detection labels](#detection-labels) below spell out each part. Deterministic and offline: same registry → same table, byte-for-byte.

What each label means:

- `static`: a default `aak scan` judges this part from files, offline.
- `static: gap (no rule yet)`: a scan of files could judge this part, but no rule does yet.
- `opt-in: <mode>`: only with that flag, command or environment variable; some of them make network calls.
- `dynamic: out of scope`: needs a running system, which a scan of files does not have.
- `organisational: out of scope`: a process or a decision, not a property of any file.

**AAK covers 7/10 categories** with ≥ 1 deterministic rule. Rule IDs are listed so the claim is auditable — click through to `docs/rules/`. Source taxonomy: <https://owasp.org/www-project-agentic-skills-top-10/>.

Taxonomy version: **1.0 (2026)** (an OWASP incubator project). Coverage is partial on purpose: a rule ships only where a static check over a skill bundle gives a deterministic answer. The Detection column says whether an uncovered category is outside what a static scan can see or simply unwritten (`static: gap`).

| OWASP | Title | Rules mapped | # rules | Detection | Rule IDs |
| --- | --- | :---: | :---: | --- | --- |
| **AST01** | Malicious Skills | 3 or more | 5 | static; dynamic: out of scope | `AAK-SKILL-001`, `AAK-SKILL-002`, `AAK-SKILL-003`, `AAK-SKILL-004`, `AAK-SKILL-006` |
| **AST02** | Supply Chain Compromise | 3 or more | 3 | static; opt-in: `aak update`; dynamic: out of scope | `AAK-AST02-001`, `AAK-SKILL-INSTALL-MALICIOUS-001`, `AAK-SKILL-INSTALL-UNPINNED-002` |
| **AST03** | Over-Privileged Skills | 3 or more | 3 | static; dynamic: out of scope | `AAK-AST03-001`, `AAK-AST03-002`, `AAK-COMPOSE-003` |
| **AST04** | Insecure Metadata | 3 or more | 3 | static | `AAK-AST04-001`, `AAK-SKILL-004`, `AAK-SKILL-005` |
| **AST05** | Untrusted External Instructions | 1-2 | 1 | static; dynamic: out of scope | `AAK-AST05-001` |
| **AST06** | Weak Isolation | none | 0 | dynamic: out of scope | — |
| **AST07** | Update Drift | 1-2 | 1 | static; dynamic: out of scope | `AAK-AST02-001` |
| **AST08** | Poor Scanning | none | 0 | organisational: out of scope | — |
| **AST09** | No Governance | none | 0 | organisational: out of scope | — |
| **AST10** | Cross-Platform Reuse | 1-2 | 1 | static | `AAK-AST10-001` |

## What the rules alone catch

On the held-out split of MaliciousSkillBench, AAK's rules with no model flagged 280 of 839 malicious skills at HIGH or above (33.4%, 95% interval 30.3% to 36.6%), and 119 of 545 benign ones (21.8%, 95% interval 18.6% to 25.5%). At MEDIUM or above they flagged 691 of 839 malicious and 447 of 545 benign, so that floor does not tell the two apart. One run on 2026-12-19, of AAK 0.7.12, untuned: no rule was changed for this split. The figures describe the split's three sources, not malicious skills in general ([method and per-source figures](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/msb/RESULTS.md)).

`--llm-scan` is the opt-in for this class: it sends each `SKILL.md`'s description and instructions to a model you choose, and a skill it could not analyze is reported as not analyzed (AAK-LLM-002), never as clean. Its one evaluation so far is on MCP tool descriptions, not skills: MCPTox, run on 2026-10-20 against AAK 0.6.23 ([results](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/llm_scan_eval/RESULTS.md)). No figure for it on skills exists yet.

## Detection labels

Each entry, split into the parts AAK can and cannot judge, with one label per part. An opt-in part names the rules that need the mode.

### AST01: Malicious Skills

- **static**: SKILL.md payloads: post-install commands, hidden characters, exfiltration primitives, names that hijack a trusted skill, and instructions hidden in HTML comments.
- **dynamic: out of scope**: What a skill's scripts do when they run.

### AST02: Supply Chain Compromise

- **static**: External resources a skill bundle pulls with nothing pinned, launcher runs with no exact version, and installs of packages the bundled malicious-release feed lists.
- **opt-in: `aak update`**: Downloads advisory, malicious-release and vulnerability feeds fresher than the copies bundled with the release. Rule: AAK-SKILL-INSTALL-MALICIOUS-001.
- **dynamic: out of scope**: A source that turns malicious before any feed lists it.

### AST03: Over-Privileged Skills

- **static**: Code or body text that does more than the skill's manifest declares (network calls, shell, file writes, credential reads), and the other direction: a SKILL.md `allowed-tools` that pre-approves a shell or write tool with no command or path pattern, or a write or network tool nothing in the bundle refers to.
- **dynamic: out of scope**: Whether a skill uses the tools it was granted while it runs.

### AST04: Insecure Metadata

- **static**: Frontmatter that executes when parsed, descriptions that hijack a trusted skill name, and injection triggers in frontmatter.

### AST05: Untrusted External Instructions

- **static**: A SKILL.md, or a markdown file of its bundle that it links, telling the agent to fetch a remote document and follow what it says. AAK-AST02-001 reports unpinned code and packages, not textual instructions.
- **dynamic: out of scope**: What those documents say when the agent fetches them.

### AST06: Weak Isolation

- **dynamic: out of scope**: Whether a skill runs sandboxed is a property of the runtime that loads it, not of anything in the bundle.

### AST07: Update Drift

- **static**: The pinning half: external resources a bundle pulls with nothing pinned.
- **dynamic: out of scope**: Whether a deployed copy drifted from its known-good version; that needs the deployed copy and a baseline, which a repository scan does not have.

### AST08: Poor Scanning

- **organisational: out of scope**: Whether a registry or marketplace scanned a skill; nothing in a bundle records it.

### AST09: No Governance

- **organisational: out of scope**: Inventories, approval workflows and revocation; not a property of any file.

### AST10: Cross-Platform Reuse

- **static**: Platform manifests in one bundle whose security metadata disagrees.
