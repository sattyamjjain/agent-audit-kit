# The State of MCP Security, 2026

By Sattyam Jain

**<!-- report:noauth-pct -->40.9<!-- /report -->% of the public MCP server configs we scanned (<!-- report:noauth-n -->7,426<!-- /report --> of <!-- report:corpus -->18,146<!-- /report -->) declare no credential or recognised auth header for a remote server.**

`AAK-MCP-001`, the rule behind that figure, reads the config alone. A server that
follows the MCP authorization specification has no credential in the config either:
the client gets HTTP 401 with a `WWW-Authenticate` challenge and runs OAuth when it
connects. On 2026-10-11, before v1.1 changed the rule, we probed the 1,311 hits behind
report v1.0's headline, in the corpus whose registry half was the 40-page slice
that v2.0 replaced: 514 (39.2%) pointed at a server that turned an
unauthenticated client away and 448 (34.2%) at one that accepted it, and
424 of the 458 refusing endpoints sent a `Bearer` challenge. The
[AAK-MCP-001 measurement](../../benchmarks/aak_mcp_001/RESULTS.md) has the rest of
what the servers answered. Because the config cannot tell such a server from
an open one, the rule reports at info severity from version 2.1, where it was
critical; `aak scan --live` raises it to critical for a server it lists without
sending a credential.

**Report version 2.1** · **Published 2026-08-17, revised 2026-10-15, 2026-10-28, 2026-11-10, 2026-11-26, 2026-11-29, 2026-12-03, 2026-12-06, 2026-12-07, 2026-12-11, 2026-12-21 and 2026-12-25** · **Scan date 2026-07-26** · **Corpus:** <!-- report:corpus -->18,146<!-- /report --> distinct public MCP server configs · **Tool:** AgentAuditKit (offline, deterministic) · **Licence:** Apache-2.0 (same as the tool)

> **Stable identity.** Cite this document as *The State of MCP Security, 2026*,
> version 2.1. The version changes when a number in it changes or when the
> description of one is corrected; re-running the pipeline on the same committed
> corpus reproduces this exact file, so version 2.1 always refers to these numbers.
> Version 2.1 supersedes version 2.0 (2026-12-25): the corpus, the harness and the
> feed snapshot are the same, and `AAK-MCP-001` reports at info severity from the
> config alone, so the configs with a critical finding fall from 7,449 (41.1%) to
> <!-- report:critical-n -->24<!-- /report --> (<!-- report:critical-pct -->0.1<!-- /report -->%), the configs graded A rise from 10,278 to
> <!-- report:grade-a -->17,610<!-- /report -->, and the headline figure does not move (see
> [What changed in v2.1](#what-changed-in-v21)). Version 2.0 had superseded
> version 1.10 (2026-12-21) and corrected every version before it. Versions 1.0 to 1.10 called their registry half the official MCP
> Registry's latest-version servers, but the fetch stopped at a 40-page cap and
> read only the registry's first 1,641 servers in name order, from `ac.` to
> `com.clauxel.`. Those names run well above the rest of the registry on the
> headline rule, so the headline overstated it. Version 2.0 scanned the whole
> registry as it stood on the same date, rebuilt from a complete walk, and the
> headline fell below half (see the erratum under
> [What changed in v2.0](#what-changed-in-v20)). Version 1.10 had superseded
> version 1.9 (2026-12-11): the corpus and the harness are
> the same, and two rule fixes took one critical finding off one config and six
> high `AAK-MCP-003` findings off three others, two of which move up a grade (see
> [What changed in v1.10](#what-changed-in-v110)). Version 1.9 had superseded
> version 1.8 (2026-12-07): every figure is the same, and the
> headline now says what `AAK-MCP-001` reads: these configs declare no credential
> or recognised auth header for a remote server, where version 1.8 said "no
> authentication" (see [What changed in v1.9](#what-changed-in-v19)). Version 1.8
> had superseded version 1.7 (2026-12-06): the corpus and the harness are the same,
> and three rule fixes took 243 medium and
> low findings off it. `AAK-MCP-006` no longer reads a Windows absolute path or
> `dotnet` as a relative command, and `AAK-MCP-007` judges only the package a
> launcher fetches, so it reports no config in the corpus; 21 configs move up a
> grade, and no critical or high finding moved. Version 1.7 had superseded version
> 1.6 (2026-12-03): the corpus, the scan and every measured figure are the same, and one sentence
> about inline credentials is corrected, because the 100% it stated was circular
> (see the erratum under [What changed in v1.7](#what-changed-in-v17)). Version 1.6
> had superseded 1.5 (2026-11-29) after three rules added after
> agent-audit-kit 0.6.36 reported seven configs: a `gemini-mcp-tool` launch with no
> fixed release in three (high), the host's Docker socket mounted into an MCP server
> container in one (critical, which moves it from grade B to C), Docker's MCP Gateway
> started from its CLI with no version in two, and a DBHub launch with no fixed
> release in one (medium). Version 1.5 had superseded 1.4 (2026-11-26) after a rule
> change reported MCP servers launched from a container image with no `@sha256`
> digest in twelve configs. Version 1.4 had superseded 1.3 (2026-11-10) after two rule
> fixes took three false findings off the corpus. Version 1.3 had superseded 1.2 (2026-10-28) after a rule
> added in 0.6.34 found a browser-automation server with the user's own browser in
> reach in six configs, 1.2 had superseded 1.1 (2026-10-15) after a rule added in
> 0.6.28 found a critical flaw in one more config, and 1.1 had superseded 1.0
> (2026-08-17) after corrected rules and a corrected scan harness moved the figures.
> [What changed in v2.1](#what-changed-in-v21) holds the table of every number that
> moved since v1.0, and why. See [How to cite this report](#how-to-cite-this-report).

We statically scanned **<!-- report:corpus -->18,146<!-- /report --> distinct public Model Context Protocol server
configurations** and measured what fraction fail each security rule family. The
headline: **more than 2 in 5 public MCP configs declare no credential or recognised
auth header for a remote server.** Every number below
carries its numerator, denominator, and — where a metric is not computable for
the whole corpus — its coverage.

**Methods in one paragraph.** The corpus stands at **2026-07-26** and comes from two
provenance-tracked sources: <!-- report:corpus-crawl -->664<!-- /report --> GitHub-crawled `.mcp.json` files
(`benchmarks/data/`, collected that day) and <!-- report:corpus-registry -->17,482<!-- /report --> servers of the official MCP Registry
(`registry.modelcontextprotocol.io`) as it stood that day, each at the newest version it
had published by then, rebuilt from a complete walk of the registry on 2026-12-25. The
two are deduplicated by SHA-256 of the normalised JSON. Each config was written alone into an empty directory as `.mcp.json`, scanned
with AgentAuditKit's engine and graded on the same penalty-based A–F scale as
`aak score`. The scan makes **zero network calls** and is **deterministic**: the
same corpus yields a byte-identical `results.json` across runs and Python hash
seeds. Reproduce the published numbers with `make report` (offline); refreshing the
corpus itself is a separate, explicitly network step
(`python research/state-of-mcp-2026/fetch_registry.py`). Full detail,
including what a config-only corpus cannot measure, is in [Method](#method) and
[Limitations](#limitations).

## Headline findings

| Finding | Rule | Share of corpus |
|---------|------|----------------:|
| Remote MCP server with **no credential or recognised auth header** in the config | `AAK-MCP-001` (info) | **<!-- report:noauth-pct -->40.9<!-- /report -->%**, <!-- report:noauth-n -->7,426<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> |
| Carries at least one **critical** finding | — | <!-- report:critical-pct -->0.1<!-- /report -->% (<!-- report:critical-n -->24<!-- /report -->) |
| Fetches and executes a package at launch via `npx`/`uvx` (supply-chain surface) | `AAK-MCP-005` (medium) | <!-- report:mcp005-pct -->45.1<!-- /report -->% (<!-- report:mcp005-n -->8,190<!-- /report -->) |
| OAuth surface with **no RFC 9728** Protected-Resource-Metadata discovery | `AAK-OAUTH-008` (low) | <!-- report:oauth008-pct -->6.7<!-- /report -->% (<!-- report:oauth008-n -->1,221<!-- /report -->) |
| Launches a package with **no pinned version** | `AAK-SUPPLY-001` (medium) | <!-- report:supply001-pct -->3.6<!-- /report -->% (<!-- report:supply001-n -->652<!-- /report -->) |
| Command uses a **relative path** (PATH-hijack surface) | `AAK-MCP-006` (medium) | <!-- report:mcp006-pct -->3.1<!-- /report -->% (<!-- report:mcp006-n -->560<!-- /report -->) |
| **stdio launcher injection**: shell interpreter with exec flag / interpolated args | `AAK-MCP-STDIO-LAUNCHER-INJECT-001` (high) | <!-- report:launcher-inject-pct -->0.3<!-- /report -->% (<!-- report:launcher-inject-n -->49<!-- /report -->) |
| Deprecated **SSE** transport (2026-07-28 stateless break) | `AAK-TRANSPORT-003` (medium) | <!-- report:transport003-pct -->2.6<!-- /report -->% (<!-- report:transport003-n -->477<!-- /report -->) |
| **Secret in the env block** (hardcoded credential) | `AAK-MCP-003` (high) | <!-- report:mcp003-pct -->0.2<!-- /report -->% (<!-- report:mcp003-n -->31<!-- /report -->) |
| URL contains an **internal network address** (SSRF surface) | `AAK-MCP-009` (high) | <!-- report:mcp009-pct -->0.0<!-- /report -->% (<!-- report:mcp009-n -->3<!-- /report -->) |

Auth posture, the 2026-07-28 profile:

- **No credential or recognised auth header for a remote server:** <!-- report:noauth-n -->7,426<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> (**<!-- report:noauth-pct -->40.9<!-- /report -->%**).
  The config is all the rule reads; see the note under the headline for what the
  servers answered.
- **RFC 9728 PRM discovery:** <!-- report:rfc9728-n -->0<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> (**<!-- report:rfc9728-pct -->0.0<!-- /report -->%**). This counts configs
  that reference the discovery document; it does not say whether a server serves
  it. A live probe of the corpus's public endpoints on 2026-10-11 found that more
  than half of those that answered DNS do
  ([AAK-MCP-001 measurement](../../benchmarks/aak_mcp_001/RESULTS.md)).
- **Remote configs:** <!-- report:remote-n -->9,002<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> (<!-- report:remote-pct -->49.6<!-- /report -->%).
  **<!-- report:inline-auth-n -->1,221<!-- /report --> of <!-- report:inline-auth-d -->9,002<!-- /report --> (<!-- report:inline-auth-pct -->13.6<!-- /report -->%)** carry a credential field in the config itself: an
  `Authorization` header, a bearer token, a token or API-key field, or an `auth`
  block. None of them references RFC 9728 discovery. The check reads which field
  is present, not its value, so it counts a pasted secret and an env-var reference
  such as `${API_KEY}` alike, and a registry config's header holds the `${SECRET}`
  placeholder the conversion writes.

## Method

### Corpus construction

Two provenance-tracked sources, deduplicated by configuration content (SHA-256
of the normalised JSON):

| Source | Candidates | In corpus |
|--------|-----------:|----------:|
| GitHub-crawled `.mcp.json` files (`benchmarks/data/`) | <!-- report:crawl-candidates -->748<!-- /report --> | <!-- report:corpus-crawl -->664<!-- /report --> |
| Official MCP Registry as it stood on 2026-07-26 (`registry.modelcontextprotocol.io`) | <!-- report:registry-candidates -->17,485<!-- /report --> | <!-- report:corpus-registry -->17,482<!-- /report --> |
| **Combined** | **<!-- report:corpus-candidates -->18,233<!-- /report -->** | **<!-- report:corpus -->18,146<!-- /report -->** |

<!-- report:corpus-duplicates -->86<!-- /report --> byte-duplicate configs and <!-- report:corpus-unparseable -->1<!-- /report --> unparseable file were removed.

The registry half is the registry as it stood at 2026-07-26T10:38Z, the time of
the original fetch: every server that had published a version by then and was
active then, at the newest version it had published by then. It is rebuilt from a
complete walk of the registry on 2026-12-25, which followed the cursor until the
registry returned none: 3,956 pages, 395,535 version entries, 105,337 distinct
server names. Of those names, 17,788 had published a version by the cutoff, and
17,647 of them were still active at it. The
**<!-- report:registry-servers -->17,485<!-- /report --> registry servers** among them
with a remote endpoint or a package to launch are each converted to a scannable
`.mcp.json`-shaped config. A server with a remote endpoint becomes one `http` or
`sse` entry for that endpoint, carrying the names of the headers it declares. A
package server launches the release its registry record states:
`npx -y <package>@<version>` for npm, `uvx <package>@<version>` for PyPI, and
`docker run` of the image for OCI.

The rebuild is an estimate. A server deleted from the registry between the cutoff
and the walk is missing from it, and the registry keeps no record of one. The
1,641 servers the original fetch read show the size of that gap: 1,596 of them
are in the rebuild, 1,590 at the same version and 1,593 with the same config, and
45 have since been deleted. In v1.10's scan 19 of those 45 had an `AAK-MCP-001`
finding, against 1,021 of the other 1,594 configs, so the deletions do not
inflate the headline.

Provenance for every registry server (name, version, transport, auth mode,
source URL) is recorded in `corpus/registry-manifest.json`, with the walk date
(`fetched_at`) and the cutoff (`as_of`), so each number here is reproducible from
the committed manifest without re-fetching. The manifest is rebuilt offline from
the raw registry pages the walk cached (`fetch_registry.py --from-cache`), so a
change to the conversion does not move the snapshot.

### Scanning

Each config is written alone into an empty directory as `.mcp.json`, the name the
crawler saved it under and one that every AgentAuditKit scanner that reads MCP
configs opens, then scanned with AgentAuditKit's engine and scored with the same penalty-based A–F grade the
`aak score` command and the MCP Security Index use. The scan is **offline** (zero
network calls) and **deterministic**: the same corpus yields a byte-identical
`results.json` on every run, across Python hash seeds — the property that makes a
published number auditable.

Note on what is and isn't config-detectable: rule families that live in a
client `.mcp.json` — auth headers, launcher injection, relative-path commands, env
secrets, `npx`/`uvx` fetch-execute, unpinned launches, CVE version pins,
transport — fire here. Families that require
**server source** (tool-poisoning `AAK-POISON-*`, taint `AAK-TAINT-*`, the
`AAK-MCP-STDIO-CMD-INJ-*` source detectors) do not fire on a config-only corpus
and are reported as ~0% by construction, not by absence of risk. The MCP CVE
version pins (`agent_audit_kit/scanners/mcp_cve_pins_2026_07.py`, and the older
pins in `supply_chain.py`) fire when a config launches a package at an affected
version, or names one whose fixed version it cannot show, such as an unpinned git
launch. A registry config launches the version its record states, so a pin fires
there only on an affected release.

The top-misconfiguration table and the OWASP MCP tally leave out two advisory
posture rules, `AAK-MCP-ATTEST-001` (deny-by-default attestation, which fires on
nearly every config) and `AAK-MCP-007` (no version pin in `args`), so neither
figure is inflated. `results.json` lists them under `excluded_advisory_rules`, and
its per-rule `rule_hit_rate` keeps each one that fires; `AAK-MCP-007` fires on no config
since v1.8 (step xviii).

### Reproduce

```bash
make report          # refreshes results.json from the committed manifest, offline + deterministic
# or, explicitly:
python research/state-of-mcp-2026/run_report.py \
    --corpus benchmarks/data \
    --registry-manifest research/state-of-mcp-2026/corpus/registry-manifest.json \
    --out research/state-of-mcp-2026/results.json
```

Refreshing the corpus itself (the one network step) is separate. The walk runs
until the registry returns no `nextCursor`, with no page cap and no target count,
and caches every raw page:

```bash
python research/state-of-mcp-2026/fetch_registry.py
# rebuild the 2026-07-26 registry from a complete walk's cached pages, offline:
python research/state-of-mcp-2026/fetch_registry.py --from-cache DIR \
    --fetched-at 2026-12-25 --as-of 2026-07-26T10:38:00Z
```

The second command writes the committed manifest
(`corpus/registry-manifest.json` → `distinct_latest_servers`, `fetched_at`
**2026-12-25**, `as_of` **2026-07-26T10:38:00Z**, `complete_walk` **true**). The
fetcher refuses to build a manifest from a walk that stopped with a cursor still
set, unless asked with `--allow-slice`, and then records `complete_walk: false`;
`tests/test_corpus_target_consistency.py` fails on a committed manifest that is
not a complete walk.

## Grade distribution (score calibration)

| Grade | Configs | Share |
|:-----:|--------:|------:|
| A | <!-- report:grade-a -->17,610<!-- /report --> | <!-- report:grade-a-pct -->97.0<!-- /report -->% |
| B | <!-- report:grade-b -->353<!-- /report --> | <!-- report:grade-b-pct -->1.9<!-- /report -->% |
| C | <!-- report:grade-c -->75<!-- /report --> | <!-- report:grade-c-pct -->0.4<!-- /report -->% |
| D | <!-- report:grade-d -->46<!-- /report --> | <!-- report:grade-d-pct -->0.3<!-- /report -->% |
| F | <!-- report:grade-f -->62<!-- /report --> | <!-- report:grade-f-pct -->0.3<!-- /report -->% |

n = <!-- report:corpus -->18,146<!-- /report -->. The median config scores **<!-- report:median-grade -->A<!-- /report -->**. **<!-- report:critical-n -->24<!-- /report --> (<!-- report:critical-pct -->0.1<!-- /report -->%)** carry at least one
critical-severity finding. `AAK-MCP-001`, *a remote server with no credential or
recognised auth header in the config*, reports at info severity from the config
alone and costs a config no points; through version 2.0 it was critical and
accounted for almost every critical finding. The most common finding of any
severity is a package fetched and run at launch through `npx` or `uvx`
(`AAK-MCP-005`, medium).

## Why this matters now — and the two wedges

The market backdrop is a supply-chain and trust crisis, not a scanner gap:

- **Shai-Hulud 2.0** — the self-propagating npm worm that republishes legitimate
  packages with a malicious `preinstall` script and uses GitHub infrastructure as
  C2 — compromised **25,000+ repositories across ~350 maintainers** (Zapier,
  PostHog, Postman), with a *Mini Shai-Hulud* resurgence in May 2026 hitting 170+
  npm packages ([Microsoft Security](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/)).
  Our finding that **<!-- report:mcp005-pct -->45.1<!-- /report -->% of public MCP configs fetch and execute a package
  at launch through `npx`/`uvx`**, and <!-- report:supply001-pct -->3.6<!-- /report -->% launch one with no pinned version,
  is that same blast radius, one `.mcp.json` away.
- **NSA MCP hardening guidance** — the NSA AISC *MCP Security Design
  Considerations* CSI (U/OO/6030316-26, 2026-05-20) put MCP posture on
  government letterhead. It is prose, not a checklist — so the gap is *evidence*,
  not awareness.

Against that backdrop, two things a free hosted scanner structurally can't match:

1. **Offline + deterministic scanning.** Zero network calls in the default scan
   path; the same input always yields the same finding (no model in the loop), so
   CI diffs, audit re-runs, and regression baselines stay byte-stable. This report
   is itself the proof: every number regenerates identically from the committed
   manifest.
2. **A compliance-evidence crosswalk.** Every rule is mapped — rule by rule — to
   the **NSA MCP Security CSI** control it evidences and its **OWASP Agentic
   Top-10 (2026)** slot (also OWASP MCP Top-10 and EU AI Act), emitted as
   machine-readable evidence: `agent-audit-kit --emit-coverage --format json`
   (see [`docs/coverage.json`](../../docs/coverage.json) and
   [`docs/crosswalk/nsa-csi-owasp-agentic.md`](../../docs/crosswalk/nsa-csi-owasp-agentic.md)).
   That turns a finding into audit evidence an assessor can cite.

We are **not** claiming to be first — public MCP-security surveys and vendor
disclosures predate this. What is offline, deterministic, and standards-mapped is
the combination.

## 2026-07-28 stateless-transport exposure

The ratified 2026-07-28 spec removes the `initialize` handshake and the
`Mcp-Session-Id` header (stateless core). The measurable proxy in a client config
is deprecated **SSE** transport: **<!-- report:transport003-n -->477<!-- /report --> configs (<!-- report:transport003-pct -->2.6<!-- /report -->%)** still declare it
(`AAK-TRANSPORT-003`, from a `type` or `transport` key or an `/sse` endpoint) and
will break when the session model goes. The corpus declares
<!-- report:transport-stdio -->9,836<!-- /report --> stdio server entries, <!-- report:transport-http -->8,660<!-- /report --> streamable-HTTP
ones and <!-- report:transport-sse -->482<!-- /report --> SSE ones.

## Responsible-disclosure posture

Findings here are aggregate and de-identified; no server is named as vulnerable.
The corpus is public registry metadata and public GitHub `.mcp.json` files. AAK's
90-day [disclosure policy](../../docs/disclosure-policy.md) governs any per-server
notification.

## Limitations

- **Config-only for source-based families.** Tool-poisoning and taint need server
  source; their ~0% here is a coverage boundary, not an all-clear (stated above).
- **The registry half is a rebuild of 2026-07-26, made on 2026-12-25.** It misses
  servers deleted from the registry in between, about 2.7% of the servers the
  original fetch read (see [Corpus construction](#corpus-construction)). It
  describes the registry on that date, not today's: by 2026-12-25 the registry
  held 105,337 server names, about six times as many, and this report does not
  measure them.
- **The crawl half is GitHub Code Search's sample**, ranked by relevance and
  stars, so it is not a uniform sample of public configs either.
- **Registry configs are synthesised from the registry record.** Each takes the
  record's first remote that declares headers (or its first remote), or its first
  package. Header values, package arguments and runtime hints are not carried
  over, so a server whose real config differs from that shape is measured on the
  shape.
- **Auth posture is inferred from declared config**, not a live probe — a server
  could enforce auth the config doesn't declare (and vice-versa), which is why
  `AAK-MCP-001` reports at info severity here. The separate
  2026-10-11 probe of v1.0's hits, summed up under the headline, shows how often a
  server turned an unauthenticated client away.
- **"Benign" is not claimed.** This measures declared posture, not exploitability;
  see the [benign-slice false-positive rate](../../benchmarks/false_positive/RESULTS.md)
  for how precise the high-severity findings are.

## What changed in v2.1

Version 2.1 rescans the corpus of version 2.0 with the same harness and feed
snapshot. One rule changed:

- **(xxiv)** `AAK-MCP-001` reports a remote server whose config declares no
  credential or recognised auth header at info severity, where it was critical. A
  server that follows the MCP authorization specification declares none either and
  runs OAuth when the client connects, so the config alone cannot tell it from an
  open server. The rule is critical only when `aak scan --live` lists the server in
  the same run without sending a credential. This report makes no network call, so
  all 7,522 of its `AAK-MCP-001` findings are info, and the
  <!-- report:noauth-n -->7,426<!-- /report --> configs they fall on, the headline,
  are the same. An info finding costs a config no points: 7,425 configs lose their
  only critical finding, and 7,332 more grade A. An info `AAK-MCP-001` finding also
  no longer stands down a composition finding the way a critical one did, so one
  config keeps an `AAK-COMPOSE-001` finding (high) that version 2.0 left out.

Figures that moved: configs with a critical finding, 7,449 (41.1%) to
<!-- report:critical-n -->24<!-- /report --> (<!-- report:critical-pct -->0.1<!-- /report -->%);
critical findings, 7,556 to <!-- report:findings-critical -->34<!-- /report -->; configs
with a high finding, 175 to <!-- report:high-n -->176<!-- /report -->; high findings, 276
to <!-- report:findings-high -->277<!-- /report -->; every grade; and the configs with a
composition finding in [PREVALENCE.md](PREVALENCE.md), 1 to 2. The median and top-decile
grades, the medium and low counts, every rule's config count but `AAK-COMPOSE-001`'s,
every other category and the OWASP MCP tally are version 2.0's: the tally and the
categories count a config by the findings it has, at any severity.

Every figure since v1.0, and the step that moved it; steps (0) to (viii) are
[v1.1's](#what-changed-in-v11), (ix) is [v1.2's](#what-changed-in-v12), (x) is
[v1.3's](#what-changed-in-v13), (xi) and (xii) are [v1.4's](#what-changed-in-v14),
(xiii) is [v1.5's](#what-changed-in-v15), (xiv) to (xvi) are
[v1.6's](#what-changed-in-v16), (xvii) to (xx) are
[v1.8's](#what-changed-in-v18), (xxi) and (xxii) are
[v1.10's](#what-changed-in-v110), (xxiii) is [v2.0's](#what-changed-in-v20) and (xxiv)
is v2.1's. v1.7 and v1.9 moved no
figure ([What changed in v1.7](#what-changed-in-v17), [v1.9](#what-changed-in-v19)).
Every share moves at (xxiii), because the denominator does; a row records a step
only where its count moved:

| Figure | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 | v1.5 | v1.6 | v1.7 | v1.8 | v1.9 | v1.10 | v2.0 | v2.1 | What moved it |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|---|
| Configs that declare no credential or recognised auth header for a remote server (`AAK-MCP-001`) | 1,201 (52.1%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 1,166 (50.6%) | 7,426 (40.9%) | <!-- report:noauth-n -->7,426<!-- /report --> (<!-- report:noauth-pct -->40.9<!-- /report -->%) | (ii) -34 · (iii) -1 · (xxiii) +6,260 |
| Configs with a critical finding | 1,213 (52.7%) | 1,184 (51.4%) | 1,185 (51.5%) | 1,185 (51.5%) | 1,185 (51.5%) | 1,185 (51.5%) | 1,186 (51.5%) | 1,186 (51.5%) | 1,186 (51.5%) | 1,186 (51.5%) | 1,186 (51.5%) | 7,449 (41.1%) | <!-- report:critical-n -->24<!-- /report --> (<!-- report:critical-pct -->0.1<!-- /report -->%) | (ii) -34 · (iii) -1 · (v) +6 · (ix) +1 · (xvi) +1 · (xxiii) +6,263 · (xxiv) -7,425 |
| Configs with a high finding | 165 (7.2%) | 110 (4.8%) | 110 (4.8%) | 110 (4.8%) | 110 (4.8%) | 110 (4.8%) | 113 (4.9%) | 113 (4.9%) | 113 (4.9%) | 113 (4.9%) | 112 (4.9%) | 175 (1%) | <!-- report:high-n -->176<!-- /report --> (<!-- report:high-pct -->1<!-- /report -->%) | (ii) -37 · (iv) -36 · (v) +18 · (xiv) +3 · (xxii) -1 · (xxiii) +63 · (xxiv) +1 |
| Configs launching a package with no pinned version (`AAK-SUPPLY-001`) | 0 (0.0%) | 284 (12.3%) | 284 (12.3%) | 284 (12.3%) | 284 (12.3%) | 296 (12.9%) | 296 (12.9%) | 296 (12.9%) | 296 (12.9%) | 296 (12.9%) | 296 (12.9%) | 652 (3.6%) | <!-- report:supply001-n -->652<!-- /report --> (<!-- report:supply001-pct -->3.6<!-- /report -->%) | (v) +444 · (vi) -160 · (xiii) +12 · (xxiii) +356 |
| Configs with an env secret, `AAK-MCP-003` | 70 (3.0%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 30 (1.3%) | 27 (1.2%) | 31 (0.2%) | <!-- report:mcp003-n -->31<!-- /report --> (<!-- report:mcp003-pct -->0.2<!-- /report -->%) | (iv) -40 · (xxii) -3 · (xxiii) +4 |
| Configs with an env secret, `AAK-SECRET-007` | 70 (3.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | <!-- report:secret007-n -->0<!-- /report --> (<!-- report:secret007-pct -->0.0<!-- /report -->%) | (v) -70 |
| Configs with an internal-network URL (`AAK-MCP-009`) | 44 (1.9%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.1%) | 3 (0.0%) | <!-- report:mcp009-n -->3<!-- /report --> (<!-- report:mcp009-pct -->0.0<!-- /report -->%) | (ii) -41 |
| Configs with a relative-path command (`AAK-MCP-006`) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 179 (7.8%) | 167 (7.3%) | 167 (7.3%) | 167 (7.3%) | 560 (3.1%) | <!-- report:mcp006-n -->560<!-- /report --> (<!-- report:mcp006-pct -->3.1<!-- /report -->%) | (xvii) -7 · (xix) -5 · (xxiii) +393 |
| Configs declaring SSE (`AAK-TRANSPORT-003`) | 36 (1.6%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 47 (2.0%) | 477 (2.6%) | <!-- report:transport003-n -->477<!-- /report --> (<!-- report:transport003-pct -->2.6<!-- /report -->%) | (viii) +11 · (xxiii) +430 |
| Grade A | 637 (27.7%) | 789 (34.3%) | 788 (34.2%) | 787 (34.2%) | 788 (34.2%) | 788 (34.2%) | 788 (34.2%) | 788 (34.2%) | 790 (34.3%) | 790 (34.3%) | 790 (34.3%) | 10,278 (56.6%) | <!-- report:grade-a -->17,610<!-- /report --> (<!-- report:grade-a-pct -->97.0<!-- /report -->%) | (0) -1 · (ii) +21 · (iv) +2 · (v) -28 · (vi) +160 · (viii) -2 · (ix) -1 · (x) -1 · (xi) +1 · (xvii) +1 · (xviii) +1 · (xxiii) +9,488 · (xxiv) +7,332 |
| Grade B | 1,421 (61.7%) | 1,279 (55.5%) | 1,280 (55.6%) | 1,281 (55.6%) | 1,280 (55.6%) | 1,280 (55.6%) | 1,279 (55.5%) | 1,279 (55.5%) | 1,282 (55.7%) | 1,282 (55.7%) | 1,283 (55.7%) | 7,233 (39.9%) | <!-- report:grade-b -->353<!-- /report --> (<!-- report:grade-b-pct -->1.9<!-- /report -->%) | (ii) +5 · (iii) +1 · (iv) +10 · (v) +8 · (vi) -160 · (viii) -6 · (ix) +1 · (x) +1 · (xi) -1 · (xvi) -1 · (xvii) -1 · (xviii) +4 · (xxii) +1 · (xxiii) +5,950 · (xxiv) -6,880 |
| Grade C | 111 (4.8%) | 96 (4.2%) | 96 (4.2%) | 96 (4.2%) | 96 (4.2%) | 95 (4.1%) | 96 (4.2%) | 96 (4.2%) | 102 (4.4%) | 102 (4.4%) | 101 (4.4%) | 503 (2.8%) | <!-- report:grade-c -->75<!-- /report --> (<!-- report:grade-c-pct -->0.4<!-- /report -->%) | (ii) -13 · (iv) -10 · (viii) +8 · (xiii) -1 · (xvi) +1 · (xviii) +6 · (xxii) -1 · (xxiii) +402 · (xxiv) -428 |
| Grade D | 49 (2.1%) | 52 (2.3%) | 52 (2.3%) | 52 (2.3%) | 52 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 45 (2.0%) | 45 (2.0%) | 46 (2.0%) | 49 (0.3%) | <!-- report:grade-d -->46<!-- /report --> (<!-- report:grade-d-pct -->0.3<!-- /report -->%) | (ii) -8 · (v) +11 · (xiii) +1 · (xvii) +1 · (xviii) -9 · (xxii) +1 · (xxiii) +3 · (xxiv) -3 |
| Grade F | 85 (3.7%) | 87 (3.8%) | 87 (3.8%) | 87 (3.8%) | 87 (3.8%) | 87 (3.8%) | 87 (3.8%) | 87 (3.8%) | 84 (3.6%) | 84 (3.6%) | 83 (3.6%) | 83 (0.5%) | <!-- report:grade-f -->62<!-- /report --> (<!-- report:grade-f-pct -->0.3<!-- /report -->%) | (0) +1 · (ii) -5 · (iii) -1 · (iv) -2 · (v) +9 · (xvii) -1 · (xviii) -2 · (xxii) -1 · (xxiv) -21 |
| Critical findings | 1,335 | 1,292 | 1,293 | 1,293 | 1,293 | 1,293 | 1,294 | 1,294 | 1,294 | 1,294 | 1,293 | 7,556 | <!-- report:findings-critical -->34<!-- /report --> | (ii) -46 · (iii) -3 · (v) +6 · (ix) +1 · (xvi) +1 · (xxi) -1 · (xxiii) +6,263 · (xxiv) -7,522 |
| High findings | 319 | 208 | 208 | 208 | 208 | 208 | 211 | 211 | 211 | 211 | 205 | 276 | <!-- report:findings-high -->277<!-- /report --> | (ii) -49 · (iv) -85 · (v) +23 · (xiv) +3 · (xxii) -6 · (xxiii) +71 · (xxiv) +1 |
| Medium findings | 4,432 | 4,930 | 4,930 | 4,936 | 4,935 | 4,954 | 4,957 | 4,957 | 4,941 | 4,941 | 4,941 | 29,746 | <!-- report:findings-medium -->29,746<!-- /report --> | (v) +645 · (vi) -160 · (viii) +13 · (x) +6 · (xii) -1 · (xiii) +19 · (xv) +1 · (xvi) +2 · (xvii) -11 · (xix) -6 · (xx) +1 · (xxiii) +24,805 |
| Low findings | 1,224 | 652 | 652 | 652 | 650 | 650 | 650 | 650 | 424 | 424 | 424 | 1,222 | <!-- report:findings-low -->1,222<!-- /report --> | (v) -572 · (xi) -2 · (xvii) -4 · (xviii) -222 · (xxiii) +798 |
| Configs with a secret-exposure finding | 70 (3.0%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.2%) | 4 (0.0%) | <!-- report:cat-secret-n -->4<!-- /report --> (<!-- report:cat-secret-pct -->0.0<!-- /report -->%) | (v) -66 |
| Configs with a transport-security finding | 42 (1.8%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 53 (2.3%) | 504 (2.8%) | <!-- report:cat-transport-n -->504<!-- /report --> (<!-- report:cat-transport-pct -->2.8<!-- /report -->%) | (viii) +11 · (xxiii) +451 |
| Configs with a supply-chain finding | 0 (0.0%) | 287 (12.5%) | 288 (12.5%) | 288 (12.5%) | 288 (12.5%) | 300 (13.0%) | 300 (13.0%) | 300 (13.0%) | 300 (13.0%) | 300 (13.0%) | 300 (13.0%) | 691 (3.8%) | <!-- report:cat-supply-chain-n -->691<!-- /report --> (<!-- report:cat-supply-chain-pct -->3.8<!-- /report -->%) | (v) +447 · (vi) -160 · (ix) +1 · (xiii) +12 · (xxiii) +391 |
| Configs with a legal-compliance finding | 0 (0.0%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 8 (0.3%) | 36 (0.2%) | <!-- report:cat-legal-n -->36<!-- /report --> (<!-- report:cat-legal-pct -->0.2<!-- /report -->%) | (v) +8 · (xxiii) +28 |

## What changed in v2.0

**Erratum.** Versions 1.0 to 1.10 described their registry half as the official
MCP Registry's latest-version servers. It was not. `fetch_registry.py --target 5000`
stopped at a 40-page cap long before it reached its target of 5,000 servers, with
a `nextCursor` still set, and the documentation said the walk ran to cursor exhaustion. The registry
lists servers in name order, so those 40 pages held its first 1,641 servers, from
`ac.inference.sh/mcp` to `com.clauxel.agentdataboundary/agentdataboundary-mcp`,
and no name after them. The 2026-07-19 walk that v1.0 compared against, 710
servers, stopped at its own cap too, so "up from 710 on 2026-07-19 (2.3×)" measured
two caps, not growth.

That range is not typical of the registry. In the registry as it stood on
2026-07-26, 64.1% of the configs in it (1,021 of 1,594) declare no credential or
recognised auth header for a remote server, against 39.5% (6,279 of 15,888) of the
rest. So the slice put the registry half at 63.5% and the headline at 50.6%, where
the whole registry of that date gives 41.8% and 40.9%.

- **(xxiii)** Version 2.0 scans the whole registry as it stood at 2026-07-26T10:38Z,
  the time of the original fetch. It is rebuilt from a complete walk on 2026-12-25,
  each server at the newest version it had published by then, if it was active
  then: 17,482 registry configs where v1.10 had 1,639. The crawl half, the
  harness, the feed snapshot and the agent-audit-kit code are v1.10's, and its 664
  configs give the figures they gave. The rebuild misses servers deleted from the
  registry since: 45 of the 1,641 the original fetch read (see
  [Corpus construction](#corpus-construction)).

What the larger corpus changes beyond the headline:

- The configs with a critical finding fall from 51.5% to
  41.1%, so both "more than half" claims
  are withdrawn. The report and PREVALENCE.md say "more than 2 in 5".
- `AAK-MCP-005`, a package fetched and run at launch through `npx` or `uvx`, is now
  the most common finding, at 45.1% against
  `AAK-MCP-001`'s 40.9%. It is medium
  severity, so `AAK-MCP-001` stays the most common critical finding.
- Remote configs fall from 71.6% to 49.6%, and
  stdio server entries now outnumber streamable-HTTP ones.
- The median config grades A, where it
  graded B.
- The comparison of "the registry grew 2.3× in a week" and the claim that the
  corpus is "the largest snapshot we know of" are withdrawn.

The 2026-10-11 probe, quoted under the headline, read v1.0's 1,311 hits, which
all came from the old corpus. It is a measurement of those endpoints and stands as
one; it does not describe the larger corpus.

The benign-slice false-positive benchmark and the `AAK-MCP-001` probe read the 40-page
slice too. Their figures are measurements of that slice and keep it, as
`corpus/registry-slice-2026-07-26.json`, with this caveat now on their pages.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v2.1](#what-changed-in-v21).

## What changed in v1.10

Version 1.10 rescans the same 2026-07-26 corpus with the agent-audit-kit code of
2026-12-21. No config was added or removed, and the harness and the feed snapshot
did not change. Two rule fixes took one critical finding off one config and six
high findings off three others:

- **(xxi)** `AAK-MCP-001` reported a remote server whose config entry sets up OAuth
  itself: Claude Code's `oauth` object (a `clientId` and a `callbackPort`), or Gemini
  CLI's `oauth` block or `authProviderType`. Such an entry tells the client that the
  server takes OAuth, which the client runs when it connects, so it declares how the
  server is reached as a credential header does. The rule now counts it as a declared
  scheme, unless its `enabled` is false. One server entry in the corpus has one, a
  Claude Code `oauth` object in a config from the GitHub crawl. Its config lists ten
  other remote servers with no credential, so it keeps its `AAK-MCP-001` finding,
  its critical finding and its grade.
- **(xxii)** `AAK-MCP-003` took any env name with `AWS_` in it for a secret's name,
  so it reported `AWS_REGION` and `AWS_PROFILE` values, and it reported a file path
  under a name such as `PRIVATE_KEY_PATH` or `KEY_FILE`, which says where a key is
  kept, as the key itself. A precision study of the rule on MCP configs in public
  repositories measured it at 13 of 31 on AI-rated verdicts (the rater is an AI
  model and is not independent of the rules it judged), and those two shapes, with
  one value that was wholly a `%VAR%` reference, were 16 of its 17 false positives
  ([real-configs study](../../benchmarks/neutral/real_configs/RESULTS.md)). The rule
  now reads an `AWS_` name as it reads any other: only a word such as `KEY`,
  `SECRET` or `TOKEN` in it makes it a secret's name. It no longer reports a value
  that is wholly one `%VAR%` reference, or one that starts like a path under a name
  ending in `_PATH`, `_FILE` or `_DIR`. Re-measured on the same 31 rows, a figure
  tuned on the rated sample, not held out, it reports 15 of them, 13 true, and lost
  no true positive. In this corpus one config loses three `AWS_PROFILE` values and
  moves from F to D, one loses two file paths, its only high findings, and moves
  from C to B, and one loses one file path and stays at F.

Figures that moved: critical findings, 1,294 to 1,293; configs with a high finding,
113 (4.9%) to 112 (4.9%); configs with an `AAK-MCP-003` finding, 30 (1.3%) to 27
(1.2%), eighth in the top-misconfiguration table of [PREVALENCE.md](PREVALENCE.md);
high findings, 211 to 205; grades B, C, D and F, and A or B in
[PREVALENCE.md](PREVALENCE.md), 2,072 to 2,073 (D or F stays at 129); and configs
tripping `MCP01:2025` in the OWASP MCP tally ([PREVALENCE.md](PREVALENCE.md), 455
(19.8%) to 453 (19.7%)). No grade's percentage moved. The headline no-auth figure,
the configs with a critical finding, the medium and low counts and every category
figure are v1.9's. The headline's wording still holds: each of the 1,166 configs
has a remote server whose entry declares no credential, recognised auth header or
OAuth setup.

## What changed in v1.9

Version 1.9 changes wording and no figure. `results.json`, the corpus, the harness
and the code that scanned it are v1.8's, so every figure in version 1.9 is
v1.8's.

- **What the headline counts.** Version 1.8's headline said these configs
  "declare a remote server with no authentication", and its grade note called the
  most common public posture "a remote server anyone can call". `AAK-MCP-001`
  cannot see either. It reads each server's `url` and `headers` in the config and
  reports a remote server when the config declares no credential or recognised
  auth header for it. A server that follows the MCP authorization specification
  needs none in the config: the client gets HTTP 401 with a `WWW-Authenticate`
  challenge and runs OAuth when it connects. In the
  [AAK-MCP-001 measurement](../../benchmarks/aak_mcp_001/RESULTS.md), 424 of the
  458 endpoints that refused an unauthenticated client on 2026-10-11 sent a
  `Bearer` challenge. Version 1.9 says what the rule reads in the headline, the
  "more than half" sentence, the headline table, the auth posture list, the grade
  note and the table below, and gives the probe's figures under the headline. The
  README, `CITATION.cff`, the docs page, [PREVALENCE.md](PREVALENCE.md), the PDF
  and the unposted drafts in the distribution checklist and under `launch/` say it
  the same way. The rule's own title, "Remote MCP server without authentication",
  is unchanged, and the generated top-ten tables of PREVALENCE.md and the PDF
  still print it.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.8

Version 1.8 rescans the same 2026-07-26 corpus with the agent-audit-kit code of
2026-12-07. No config was added or removed, and the harness and the feed snapshot did
not change. Three rule fixes took findings off the corpus and one new CVE pin added
one; no critical or high finding moved:

- **(xvii)** `AAK-MCP-006` read a server whose command is a Windows absolute path
  (`C:\...\python.exe`, `C:/Program Files/nodejs/node.exe`, `g:/.../python.exe`)
  as a relative one, and `AAK-MCP-007` read a Windows path among a launcher's
  arguments (`c:/path/to/your/nxt_legal` after `npx -y
  @modelcontextprotocol/server-filesystem`) as a package with no version. Both now
  read it as a path. Nine configs lose 11 `AAK-MCP-006` findings, seven of them
  their last, so the rule's count falls from 179 to 172 and `MCP05:2025` from 216
  to 209; three configs lose four `AAK-MCP-007` findings. One config moves from F
  to D and one from B to A.
- **(xviii)** `AAK-MCP-007` read every launcher argument that does not start with
  `-` as a package, so subcommands, ports, URLs and file names after the package
  were reported as unpinned: `npx playwright run-test-mcp-server` gave
  `run-test-mcp-server`. It now reads the arguments with the grammar
  `AAK-SUPPLY-001` uses, so it judges only the launched package, a `--from` or `-p`
  value and `--with` extras. Every package it judges in the corpus is one
  `AAK-SUPPLY-001` already reports, so it stands down on each, as before, and the
  106 configs it still reported lose all 222 of its low findings. Nineteen configs
  move up a grade: eleven from D to C, five from C to B, two from F to D and one
  from B to A.
- **(xix)** `AAK-MCP-006` reported `dotnet`, which the client finds through PATH
  as it finds `node`, as a relative command. Six configs that run `dotnet run
  --project ...` or `dotnet <file>.dll` lose one medium finding each, five of them
  their last, so the rule's count falls from 172 to 167 and `MCP05:2025` from 209
  to 205. No grade moves.
- **(xx)** `AAK-MCP-N8NMCP-CVE-2026-144960-001`, a pin added for the CVE records of
  2026-12-07, reports `n8n-mcp` below 2.98.1 on the one config that launches such a
  version: one medium finding more. The config already had a supply-chain finding,
  so no category figure moves, and no grade moves.

Figures that moved: grades A to F, and the two that [PREVALENCE.md](PREVALENCE.md)
derives from them (A or B 2,067 to 2,072; D or F 140 (6.1%) to 129 (5.6%));
medium findings (4,957 to 4,941) and low findings (650 to 424); configs whose command uses a relative path (`AAK-MCP-006`,
179 (7.8%) to 167 (7.3%)), fifth in the top-misconfiguration table; configs tripping
`MCP05:2025` in the OWASP MCP tally ([PREVALENCE.md](PREVALENCE.md), 216 (9.4%) to
205 (8.9%)); and `AAK-MCP-007`'s entry in `results.json`'s `rule_hit_rate`, 108
configs (4.7%) in v1.7, which is gone, since the rule reports none. The headline
no-auth and critical figures, the high count and every category figure are v1.7's.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.7

Version 1.7 corrects one sentence and changes no measurement. Rescanning the same
2026-07-26 corpus with the agent-audit-kit code of 2026-12-06 reproduces v1.6's
`results.json` apart from the one metric below, so every figure in the table is
v1.6's.

- **Erratum.** Version 1.6 said, under the auth posture: "Of the 424 that embed an
  inline credential, 424 of 424 (100%) hardcode a static secret rather than
  reference an env var or use OAuth." The sentence was circular. Its 424 were the
  remote configs with a credential field in the config (an `Authorization` header,
  a bearer token, a token or API-key field, or an `auth` block), and the share
  counted the ones among them that do not reference RFC 9728 discovery. No config
  in the corpus references it, so the share was 100% whatever the configs held,
  and it only restated the RFC 9728 figure. It also said more than the check
  measured: the check reads which field is present, not its value, so it cannot
  tell a hardcoded secret from an env-var reference, and the conversion writes the
  placeholder `${SECRET}` into every header of a registry config. Version 1.7
  states instead how many remote configs carry a credential field: 424 of 1,648
  (25.7%). It comes from `results.json`'s `remote_inline_credential`, which
  replaces `remote_auth_static_credential`. The README, `CITATION.cff`, the PDF and
  the Black Hat Briefings draft carried the same sentence and are corrected too.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.6

Version 1.6 rescans the same 2026-07-26 corpus with the agent-audit-kit code that
followed 0.6.36 on 2026-12-03. No config was added or removed, and the harness did
not change. Three rules added that day moved figures, each by reporting a config the
corpus already had:

- **(xiv)** `AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001` reports `gemini-mcp-tool`
  from 1.0.3, which has no fixed release: its `model` argument reaches the Gemini CLI
  unchecked, so a value such as `--yolo` turns on auto-approval. Three configs launch
  it as `npx gemini-mcp-tool` with no version and gain a high finding, under supply
  chain, `MCP04:2025` and `MCP05:2025`; none changes grade.
- **(xv)** `AAK-MCP-DBHUB-CVE-2026-142225-001` reports `@bytebase/dbhub` from 0.12.0,
  which has no fixed release either. One config launches `@bytebase/dbhub@latest` and
  gains a medium finding.
- **(xvi)** `AAK-MCP-GATEWAY-DEPLOY-001` reads Docker MCP Gateway deployments and any
  MCP server container given the host's Docker socket. One config runs an MCP server
  as `docker run ... -v /var/run/docker.sock:/var/run/docker.sock` inside `sh -c`,
  which gives the server's code, and any tool call that steers it, the host's Docker
  daemon: a critical finding, and the config moves from grade B to C. Two configs
  start the gateway as `docker mcp gateway run`, whose version is in no file, and gain
  a medium finding each, since releases below 0.43.1 carry eight CVEs. The three are
  counted under `MCP07:2025` and `MCP04:2025`.

No other change since v1.5 moved a figure. `AAK-MCP-HEADER-CLASS-001` reads Python
source and the hook verdicts of `AAK-HOOK-FAILOPEN-001` and `AAK-HOOK-MISSING-BLOCKS-001`
read Claude Code settings, neither of which the corpus holds, and the other 2 and
3 Dec CVE pins (joinly, Langflow, HealthOmics, CKAN, the documentation server,
kicad-mcp-pro, n8n) did not fire.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.5

Version 1.5 rescans the same 2026-07-26 corpus with the agent-audit-kit code that
followed 0.6.36 on 2026-11-29. No config was added or removed, and the harness did
not change. One step moved figures:

- **(xiii)** `AAK-SUPPLY-001` reads the image of an MCP server launched with
  `docker run` or `podman run`, the first argument after `run` that is not an option
  or an option's value, and reports it when it has no `@sha256` digest: no tag, a
  floating tag such as `latest`, or a fixed tag alone, since a tag can be moved to
  another image and a digest cannot. Twelve configs gain one or more medium findings,
  nineteen in all (`hashicorp/terraform-mcp-server:latest`,
  `ghcr.io/github/github-mcp-server` with no tag, `ghcr.io/code-index-mcp/mcp-index:standard`
  and the like), and one of them moves from grade C to D. They are counted under
  `AAK-SUPPLY-001`, the rule an `npx pkg@latest` launch gets, and under supply chain
  and `MCP04:2025`.

No other change since v1.4 moved a figure: the rules added since then (the
2026-11-28 and 2026-11-29 CVE pins, the bare tool allows of `AAK-TRUST-003`, the
missing hook scripts of `AAK-HOOK-FAILOPEN-001`) did not fire on the corpus, and the
config-location change of 2026-11-28 does not reach it, since every config is
scanned as `.mcp.json`.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.4

Version 1.4 rescans the same 2026-07-26 corpus with the agent-audit-kit code that
followed 0.6.36 on 2026-11-26. No config was added or removed, and the harness did
not change. Two steps moved figures, both fixes that remove a false finding:

- **(xi)** `AAK-MCP-007` read a `uvx` argument by the npm rule: a PyPI pin written
  `pkg==1.2.3` has no `@`, so it was "no version pin", and so was a home-relative
  path such as `~/Projects/...`. It now reads a `uvx` argument as a PyPI spec, the
  way `AAK-SUPPLY-001` does, and leaves such a path alone. Two configs each lose
  one low finding (`mcp-outline==1.10.1`, and a `~/` project path), and one of them
  moves from grade B to A.
- **(xii)** `AAK-POISON-006` reported a URL in a tool description twice, once as the
  URL and once as the path inside it (`//host/...`). It now reports it once, so one
  config has one medium finding fewer.

No rule added since v1.3 fired on the corpus.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).


## What changed in v1.3

Version 1.3 rescans the same 2026-07-26 corpus with agent-audit-kit 0.6.34. No config
was added or removed, and the harness did not change. One step moved figures:

- **(x)** `AAK-MCP-BROWSER-ATTACH-001`, new in 0.6.34, reports a browser-automation MCP
  server that has the user's own browser in reach: it attaches over CDP to a browser on
  the same machine or to the running browser, points `--user-data-dir` at the real
  profile, imports cookies, or turns off the renderer sandbox with `--no-sandbox`. It
  fires on 6 configs, each one MEDIUM finding, so medium findings rise by 6 and the
  configs under OWASP's MCP02:2025 rise from 14 (0.6%) to 20 (0.9%). One of the six
  moves from grade A to B. No other rule added since v1.2 fired on the corpus.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.2

Version 1.2 rescans the same 2026-07-26 corpus with agent-audit-kit 0.6.28. No config
was added or removed, and the harness did not change. One step moved figures:

- **(ix)** `AAK-RUNTIME-ADV-001`, new in 0.6.28, reads the runtime an MCP server is
  launched with. One config starts its server from an nvm install of Node.js
  22.22.3, below 22.23.4, the 22 line's fix for CVE-2026-111497 (an out-of-bounds
  write in the Brotli decoder Node.js bundles, in CISA's Known Exploited
  Vulnerabilities catalog since 2026-10-27). It is that config's first critical
  finding, so it moves from grade A to B. No other rule added since v1.1 fired on
  the corpus.

The table of every figure since v1.0, and the step that moved it, is under
[What changed in v1.10](#what-changed-in-v110).

## What changed in v1.1

Version 1.1 rescans the same 2026-07-26 corpus. No config was added or removed.
Every number that moved is below, with the step that moved it. The steps were
applied one at a time to the v1.0 code, in the order listed, and every figure was
recorded after each.

- **(0)** Version 1.0's grade table disagreed with its own `results.json`: it kept
  an earlier run's A and F counts, 637 and 85, where the data said 636 and 86.
- **(i)** Rule changes merged after the code that produced v1.0, through #991. They
  changed no config's findings on this corpus; they moved only the OWASP breakdown
  (#971, below).
- **(ii)** `AAK-MCP-001` and `AAK-MCP-009` no longer report a loopback server
  (localhost, 127.0.0.0/8, ::1, 0.0.0.0), which is the developer's own process.
- **(iii)** `AAK-MCP-001` recognises more API-key header names: any name ending in
  `_API_KEY` or `ApiKey`, and a `-Subscription-Key` suffix.
- **(iv)** `AAK-MCP-003` reports only literals that can be credentials, not
  settings such as `*_TOKEN_NAME` or short demo values.
- **(v)** The harness wrote each config as `config.mcp.json`. Seven scanners read
  MCP configs by name and never open that one, among them the supply-chain scanner
  and the CVE pin table, so up to 128 rules were never measured on the corpus. And
  `AAK-SECRET-007`, which stands down on `.mcp.json` because `AAK-MCP-003` reports
  the same env literal there, counted every env secret a second time. Each config
  is now scanned as `.mcp.json`.
- **(vi)** The registry conversion dropped the version each record states, so its
  161 npm and PyPI configs were unpinned launches by construction. They now launch
  the stated release.
- **(vii)** The OWASP MCP tally leaves out the two advisory rules, as the
  top-misconfiguration table already did.
- **(viii)** `AAK-TRANSPORT-003` reads the `type` key, where Claude Code and VS Code
  declare SSE, as well as `transport`, and reports each server once.

The table under [What changed in v1.10](#what-changed-in-v110) gives every figure at v1.0, v1.1, v1.2, v1.3, v1.4, v1.5, v1.6, v1.7, v1.8, v1.9 and v1.10, with the step that moved it.

The new findings in (v) are `AAK-SUPPLY-001`, eight CVE version pins (the Serena
pin, on 19 configs that launch Serena from its git repository or a local checkout
at no stated version, enters the top ten), and the EU AI Act Art. 50 transparency
rules on 8 configs. `AAK-MCP-007` stands
down wherever `AAK-SUPPLY-001` reports the same launch, and that is the whole
low-severity drop. In (vi) the 160 registry configs that launched an unpinned
package lose that finding, and each moves from B to A.

**Statements v1.0 made that the corrected scan does not support:**

- "19.5% of public MCP servers fetch-and-execute *unpinned* remote packages." The
  19.5% is `AAK-MCP-005`, which counts every `npx`/`uvx` launch, pinned or not.
  Unpinned launches are `AAK-SUPPLY-001`, <!-- report:supply001-pct -->3.6<!-- /report -->%, which v1.0 never measured.
- "Not a single public server serves the discovery document." The figure counts
  configs, which cannot serve anything; the 2026-10-11 probe found that more than
  half of the public endpoints that answered DNS serve it.
- "Pinned-CVE hits are rare because registry configs use unpinned `npx -y`." The
  pins never ran on the corpus in v1.0 (step v), and the registry configs were
  unpinned only because the conversion dropped their versions (step vi).

**Where order matters.** The combined effect does not depend on the order of the
steps; how it splits between two of them can:

- (iv) and (v) remove the same double-counted env literal from two sides:
  `AAK-MCP-003` at high severity in (iv), `AAK-SECRET-007` at medium in (v). In
  this order the OWASP MCP01 tally moves only in (v) (-37); the other way round it
  moves in (iv) (-38) and (v) adds 1. Grades and the count of configs with a high
  finding split differently too.
- (v) and (vi): the versions change only what `AAK-SUPPLY-001` reports, and that
  rule reads the corpus only from (v) on. In this order (v) adds `AAK-SUPPLY-001`
  to 444 configs and (vi) removes it from 160. The other way round, (vi) first
  removes `AAK-MCP-007` (low) from 160 configs and (v) then adds `AAK-SUPPLY-001` to
  284. The grade moves are the same either way.
- (ii) and (v): 2 configs lose their only critical finding in (ii) and gain a
  critical CVE pin in (v), so (ii) moves the critical count by -34 in this order and
  -32 after (v). (iii) and (vii) each shift one or two configs the same way.
- (viii) moves the same figures whether it is applied first or last.

**The OWASP MCP breakdown changed meaning as well as value.** v1.0 tallied AAK's
own `MCPnn` labels, which named different risks from OWASP's list; #971 remapped
every rule to the risk OWASP names (step i). Under OWASP's ids, with the advisory
rules left out (step vii), the most common risk is MCP07, Insufficient
Authentication & Authorization, at <!-- report:owasp-mcp07-pct -->47.8<!-- /report -->% (<!-- report:owasp-mcp07-n -->8,679<!-- /report -->). v1.0's table put its own
MCP07 label at 99.8%. The full v2.1 table is in [PREVALENCE.md](PREVALENCE.md).

## How to cite this report

Cite the report, not the repository, when you are citing a number from it — the
repository moves and the report does not. Version 2.1 refers to the 2026-07-26 scan
of <!-- report:corpus -->18,146<!-- /report --> configs described above.

**Plain text**

> Jain, S. (2026). *The State of MCP Security, 2026* (Version 2.1). AgentAuditKit.
> https://github.com/sattyamjjain/agent-audit-kit/blob/main/research/state-of-mcp-2026/REPORT.md

**BibTeX**

```bibtex
@techreport{jain2026mcpsecurity,
  author      = {Jain, Sattyam},
  title       = {The State of MCP Security, 2026},
  institution = {AgentAuditKit},
  year        = {2026},
  month       = {12},
  type        = {Technical Report},
  number      = {Version 2.1},
  url         = {https://github.com/sattyamjjain/agent-audit-kit/blob/main/research/state-of-mcp-2026/REPORT.md},
  note        = {Corpus: 18,146 distinct public MCP server configurations as of 2026-07-26, the MCP Registry half rebuilt from a complete walk on 2026-12-25. Offline, deterministic scan; reproducible with \texttt{make report}.}
}
```

Repository-level metadata is in [`CITATION.cff`](../../CITATION.cff) at the repo
root, which GitHub renders as a "Cite this repository" widget. It points at this same
identity, so the two cannot disagree about the report version.

**Citing a specific number.** Every figure above carries its numerator and
denominator; quote both. For example: "<!-- report:rfc9728-n -->0<!-- /report --> of <!-- report:corpus -->18,146<!-- /report --> public MCP configs referenced
RFC 9728 Protected Resource Metadata discovery (Jain 2026, v2.1)." If you need the
raw data, `results.json` beside this file is the machine-readable output, and
`corpus/registry-manifest.json` records per-server provenance.
