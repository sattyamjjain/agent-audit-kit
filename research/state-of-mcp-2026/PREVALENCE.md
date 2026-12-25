# State of MCP Security 2026 — Prevalence & Score Calibration

## We scanned <!-- report:corpus -->18,146<!-- /report --> distinct public MCP server configs with an offline static scanner. More than 2 in 5 declare no credential or recognised auth header for a remote server, <!-- report:critical-pct -->0.1<!-- /report -->% ship a critical-severity flaw, the median config scores a **<!-- report:median-grade -->A<!-- /report -->**, and the top 10% score an **<!-- report:top-decile-grade -->A<!-- /report -->**.

> **Reproducible data report** (empirical companion to the
> [State-of-MCP-Security report](REPORT.md), issue #23). Every "measured" number
> below comes from running
> [AgentAuditKit](https://github.com/sattyamjjain/agent-audit-kit) (fully offline,
> deterministic, Apache-2.0; the exact ruleset is the committed
> [`rules.json`](../../rules.json) bundle at this repo's HEAD) over a
> content-deduplicated corpus of public MCP configs, and is the figure of report
> version 2.1. Raw aggregate: [`results.json`](results.json). External figures are
> attributed to their sources, not measured by us.
>
> **On the corpus.** Two provenance-tracked sources, a GitHub Code Search crawl of
> public MCP config files and the official MCP Registry as it stood on 2026-07-26
> (rebuilt from a complete walk on 2026-12-25; versions before 2.0 read only its
> first 40 pages), deduplicated by file **content**: **<!-- report:corpus -->18,146<!-- /report --> distinct configs**. This is the same
> corpus [`REPORT.md`](REPORT.md) documents; the split and provenance are in the
> Methodology section below. We report the real N — <!-- report:corpus -->18,146<!-- /report --> — not a round target.

---

## Three headline numbers

1. **<!-- report:noauth-pct -->40.9<!-- /report -->% (<!-- report:noauth-n -->7,426<!-- /report -->/<!-- report:corpus -->18,146<!-- /report -->) of public MCP configs declare no credential or recognised
   auth header for a remote server**, the posture `AAK-MCP-001` reports, at info
   severity from report v2.1, where it was critical. One medium finding is more
   common: a package fetched and run at launch through `npx` or `uvx`
   (`AAK-MCP-005`). The rule reads the config
   alone, and a server that runs OAuth when the client connects has no credential
   there either, so `AAK-MCP-001` is critical only when `aak scan --live` lists the
   server without sending a credential. On 2026-10-11 we probed the 1,311 hits behind report v1.0's
   headline, in the corpus whose registry half was the 40-page slice that report
   v2.0 replaced: 514 (39.2%) pointed at a server that turned an unauthenticated client
   away and 448 (34.2%) at one that accepted it, and 424 of the 458 refusing
   endpoints sent a `Bearer` challenge
   ([AAK-MCP-001 measurement](../../benchmarks/aak_mcp_001/RESULTS.md)). The
   servers that accepted it are the part Knostic's 119-of-119 unauthenticated
   tool-listing finding corroborates from the deployment side.
2. **<!-- report:critical-pct -->0.1<!-- /report -->% (<!-- report:critical-n -->24<!-- /report -->/<!-- report:corpus -->18,146<!-- /report -->) contain at least one critical-severity finding.** Until report v2.1
   `AAK-MCP-001` was critical and drove almost all of them: 7,449 configs (41.1%)
   in v2.0.
3. **The median public MCP config scores a <!-- report:median-grade -->A<!-- /report -->; the top 10% score an <!-- report:top-decile-grade -->A<!-- /report -->.**
   (This is the empirical score-calibration anchor issue #23 asked for. The
   roadmap *guessed* "median C-, top 10% B+" — the real distribution skews higher,
   because almost no config carries a critical or high finding.)

---

## Score distribution (A–F) — the calibration

| Grade | Configs | Share | Cumulative |
|:-----:|--------:|------:|-----------:|
| **A** | <!-- report:grade-a -->17,610<!-- /report --> | <!-- report:grade-a-pct -->97.0<!-- /report -->% | <!-- report:grade-a-cum -->97.0<!-- /report -->% |
| **B** | <!-- report:grade-b -->353<!-- /report --> | <!-- report:grade-b-pct -->1.9<!-- /report -->% | <!-- report:grade-b-cum -->99.0<!-- /report -->% |
| **C** | <!-- report:grade-c -->75<!-- /report --> | <!-- report:grade-c-pct -->0.4<!-- /report -->% | <!-- report:grade-c-cum -->99.4<!-- /report -->% |
| **D** | <!-- report:grade-d -->46<!-- /report --> | <!-- report:grade-d-pct -->0.3<!-- /report -->% | <!-- report:grade-d-cum -->99.7<!-- /report -->% |
| **F** | <!-- report:grade-f -->62<!-- /report --> | <!-- report:grade-f-pct -->0.3<!-- /report -->% | 100% |

- **Median grade: <!-- report:median-grade -->A<!-- /report -->**, the grade of config <!-- report:median-rank -->9,073<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> ranked best
  first (cumulative A = <!-- report:grade-a -->17,610<!-- /report -->, A+B = <!-- report:grade-ab-n -->17,963<!-- /report -->).
- **Top 10% (the best <!-- report:top-decile-n -->1,814<!-- /report --> configs): none below <!-- report:top-decile-grade -->A<!-- /report -->** (A alone holds <!-- report:grade-a -->17,610<!-- /report -->).
- **<!-- report:grade-df-pct -->0.6<!-- /report -->% (<!-- report:grade-df-n -->108<!-- /report -->) land at D or F.**

The grade is AAK's penalty-based score (start at 100; deduct 20/CRITICAL,
10/HIGH, 5/MEDIUM, 2/LOW), identical to `aak score`. **Calibration takeaway for
#23:** on config files alone the scale has an A mode, with <!-- report:grade-a-pct -->97.0<!-- /report -->% of configs at A and
a small D/F tail, and the median lands at <!-- report:median-grade -->A<!-- /report -->, not the "C-" the roadmap assumed. The
corpus moved the story, and from report v2.1 so did `AAK-MCP-001`'s severity: at
critical it cost each config that declares no credential or recognised auth header
for a remote server 20 points, and at info it costs none. No penalty re-weighting is done in this report (that's a follow-up).

---

## Severity + category prevalence

**All findings:** <!-- report:findings-critical -->34<!-- /report --> critical · <!-- report:findings-high -->277<!-- /report --> high · <!-- report:findings-medium -->29,746<!-- /report --> medium · <!-- report:findings-low -->1,222<!-- /report --> low · <!-- report:findings-info -->7,522<!-- /report --> info.
**Per-config:** <!-- report:critical-pct -->0.1<!-- /report -->% have ≥1 critical; <!-- report:high-pct -->1<!-- /report -->% have ≥1 high.

<!-- report:category-table -->

| AAK category | Configs with ≥1 finding | Share |
|---|--:|--:|
| MCP Configuration | 18,143 | 100.0% |
| Supply Chain | 691 | 3.8% |
| Transport Security | 504 | 2.8% |
| Legal Compliance | 36 | 0.2% |
| Secret Exposure | 4 | 0.0% |
| Composition | 2 | 0.0% |
| Tool Poisoning | 1 | 0.0% |

<!-- /report -->

### OWASP MCP Top 10 — configs tripping each risk

Each rule carries the OWASP MCP Top 10 ids (v0.1, the 2025 edition) of the risks
it detects, under the titles OWASP gives them. A config trips a risk when one of
its findings carries the id; the two advisory-posture rules below are left out, as
in the top-ten table. Before report version 1.1 this table used AAK's own labels
for the ids, in a different order, so the two do not compare row for row.

<!-- report:owasp-mcp-table -->

| OWASP MCP Top 10 | Risk | Configs | Share |
|---|---|--:|--:|
| **MCP07:2025** | Insufficient Authentication & Authorization | 8,679 | 47.8% |
| **MCP04:2025** | Software Supply Chain Attacks & Dependency Tampering | 8,561 | 47.2% |
| **MCP01:2025** | Token Mismanagement & Secret Exposure | 1,280 | 7.1% |
| **MCP05:2025** | Command Injection & Execution | 612 | 3.4% |
| **MCP02:2025** | Privilege Escalation via Scope Creep | 23 | 0.1% |
| **MCP09:2025** | Shadow MCP Servers | 3 | 0.0% |
| **MCP10:2025** | Context Injection & Over-Sharing | 2 | 0.0% |
| **MCP03:2025** | Tool Poisoning | 1 | 0.0% |
| **MCP06:2025** | Intent Flow Subversion | 1 | 0.0% |

<!-- /report -->

---

## Top 10 most-common findings (advisory-posture rules excluded)

<!-- report:top-misconfig-table -->

| # | Rule | Finding | Severity | Configs | Share |
|--:|---|---|:---:|--:|--:|
| 1 | `AAK-MCP-005` | MCP server uses npx/uvx to fetch and execute remote packages | MEDIUM | 8,190 | 45.1% |
| 2 | `AAK-MCP-001` | Remote MCP server without authentication | INFO | 7,426 | 40.9% |
| 3 | `AAK-OAUTH-008` | MCP OAuth surface with no RFC 9728 Protected Resource Metadata discovery | LOW | 1,221 | 6.7% |
| 4 | `AAK-SUPPLY-001` | MCP server package not pinned to exact version | MEDIUM | 652 | 3.6% |
| 5 | `AAK-MCP-006` | MCP server command uses relative path | MEDIUM | 560 | 3.1% |
| 6 | `AAK-TRANSPORT-003` | Deprecated SSE transport in use | MEDIUM | 477 | 2.6% |
| 7 | `AAK-MCP-STDIO-LAUNCHER-INJECT-001` | MCP stdio server launches a shell-style interpreter with an exec flag or interpolated args | HIGH | 49 | 0.3% |
| 8 | `AAK-MCP-003` | MCP server environment exposes secrets | HIGH | 31 | 0.2% |
| 9 | `AAK-TRANSPORT-004` | Session token in URL query parameter | HIGH | 27 | 0.1% |
| 10 | `AAK-AIACT50-001` | Conversational agent surface with no AI-disclosure to the user | MEDIUM | 22 | 0.1% |

<!-- /report -->

Each Finding is the rule's registry title. Row 2's title says "without
authentication", but what `AAK-MCP-001` counts is a config that declares no
credential or recognised auth header for a remote server (see the first headline
number for what the servers answered).

Two advisory-posture rules are **excluded** so the story isn't inflated (tracked
in `results.json` under `excluded_advisory_rules`): `AAK-MCP-ATTEST-001`
(deny-by-default attestation — fires on ~every server) and `AAK-MCP-007` (no
version pin in `args`, LOW). The two fixes that matter, in order: **authenticate
remote servers** (<!-- report:noauth-pct -->40.9<!-- /report -->% declare no credential or recognised auth header for one) and **pin what you launch**
(<!-- report:supply001-pct -->3.6<!-- /report -->% launch a package with no pinned version, and <!-- report:mcp005-pct -->45.1<!-- /report -->% fetch and execute one
through `npx`/`uvx` at launch).

---

## Methodology

- **Corpus.** MCP config files from two provenance-tracked sources — a GitHub Code
  Search crawl across five filename queries (`.mcp.json`, `mcp.json`,
  `claude_desktop_config.json`, `cline_mcp_settings.json`, `mcp_settings.json`) and
  the official MCP Registry as it stood on 2026-07-26 — deduplicated by repo+path at
  crawl time and again by file **content** at scan time.
  <!-- corpus-provenance: 664 is the crawl-source subtotal in the deduped corpus, NOT the headline N (2,303) --> In-corpus split: **<!-- report:corpus-crawl -->664<!-- /report --> crawled + <!-- report:corpus-registry -->17,482<!-- /report --> registry = <!-- report:corpus -->18,146<!-- /report --> distinct**, from **<!-- report:corpus-candidates -->18,233<!-- /report --> candidates** (<!-- report:corpus-duplicates -->86<!-- /report --> byte-identical duplicates + <!-- report:corpus-unparseable -->1<!-- /report --> unparseable removed).
- **Registry configs.** Each registry server becomes one scannable config: its
  remote endpoint with the names of the headers it declares, or its package
  launched at the version the registry record states (`npx -y <package>@<version>`,
  `uvx <package>@<version>`).
- **Scanner.** AgentAuditKit, offline and deterministic — no cloud, LLM, or
  telemetry. Each config is written alone as `.mcp.json`, the name every scanner
  reads, and scanned via the same `run_scan` + `compute_score` the CLI and MCP
  Security Index use. Deterministic: same corpus → byte-identical `results.json`.
- **Public metadata only.** We scan committed configuration files and public
  registry metadata. No live server probing, no exploitation, no credential use.
  Rate-limited crawl, respects GitHub API limits.

### Reproducibility

- **Ruleset:** the committed, Sigstore-signable [`rules.json`](../../rules.json)
  bundle at this repo's HEAD.
- **Corpus:** regenerate `results.json` from the committed manifest, offline and
  deterministically. We deliberately do **not** publish a per-server list mapping
  repos to grades/findings — that would de-anonymize specific servers, against the
  repo's 90-day coordinated-disclosure policy. The report is aggregate-only.

```bash
git clone https://github.com/sattyamjjain/agent-audit-kit && cd agent-audit-kit
pip install -e .
make report          # refreshes results.json from the committed manifest, offline + deterministic
# refreshing the corpus itself (the one network step) is separate; the walk runs
# until the registry returns no cursor, with no page cap:
python research/state-of-mcp-2026/fetch_registry.py
```

The committed manifest records **<!-- report:registry-servers -->17,485<!-- /report --> registry servers**
(`corpus/registry-manifest.json` → `distinct_latest_servers`; `as_of`
**2026-07-26T10:38:00Z**, `fetched_at` **2026-12-25**, `complete_walk` **true**),
rebuilt offline with `fetch_registry.py --from-cache DIR --fetched-at 2026-12-25
--as-of 2026-07-26T10:38:00Z` from the walk's cached pages.

Scan your own in 30s, fully offline: `pip install agent-audit-kit && agent-audit-kit scan .`

---

## Limitations (read before quoting)

1. **Public-metadata static scan, not runtime.** A matched pattern is not proof
   of exploitability in context; a clean scan is not proof of safety. Auth posture
   is inferred from declared config, not a live probe.
2. **N of unreachable servers.** Downloads fail for private/deleted repos and
   rate-limited fetches; those are dropped, so <!-- report:corpus -->18,146<!-- /report --> is "distinct public configs we
   could fetch and parse," not "all MCP servers."
3. **Sample skews to discoverable public repos, and to the registry of one date**
   (Code Search ranks by relevance + stars). The registry half is every server
   active on 2026-07-26, rebuilt on 2026-12-25, so it misses servers deleted in
   between (about 2.7% of those the July fetch read), and it says nothing about
   the registry since: by 2026-12-25 it held 105,337 server names.
4. **External figures are as-reported** by the cited third parties (Knostic 1,862
   exposed / 119-of-119 unauthenticated; the 2,614-server 82%-path-traversal
   survey). Only the <!-- report:corpus -->18,146<!-- /report -->-config scan is ours.
5. **No CVEs/advisories were filed for this report.** A static match on a
   committed config is not live-exploitation proof, and disclosing a specific
   server is a deliberate, per-maintainer coordinated-disclosure decision — not
   something to automate off an aggregate scan. Genuine exposures surface through
   the [MCP Security Index](https://sattyamjjain.github.io/agent-audit-kit/) under
   the 90-day policy.

---

## Distribution

Ready-to-post launch copy lives in one place —
[`docs/DISTRIBUTION-CHECKLIST.md`](../../docs/DISTRIBUTION-CHECKLIST.md) — and every
quantitative token there is substituted from `results.json`. This report is the
data; the checklist is the copy. Nothing here or there auto-posts.
