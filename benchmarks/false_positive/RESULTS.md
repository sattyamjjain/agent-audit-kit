# Benign-slice HIGH/CRITICAL false-positive rate — AgentAuditKit

> Generated from `benchmarks/false_positive/run.py` over a benign slice derived
> by `corpus.py`. Run date **2026-12-26**. Offline, deterministic, no LLM.
> Reproduce: `make fp` (or `python benchmarks/false_positive/run.py`).
> The slice itself is committed as [`benign-slice.json`](benign-slice.json), so
> which servers were measured is checkable without running anything.

## Headline

On a **534-config benign slice** of public MCP servers, AgentAuditKit produces
**0 HIGH/CRITICAL findings** (0.0% of the slice). There is nothing to
adjudicate, so this run states **no false-positive rate**. Zero findings shows the
scanner is quiet on the slice and says nothing about its precision.

**The 2026-12-26 run changes no rule on the slice; one server leaves it.** The
CVE-2026-158812 pin names PyPI `mcp-workspace`, and predicate (4) drops a server
named after a pinned package, so `ai.moxt/mcp-workspace`, another project, left
the slice with its two findings (`AAK-MCP-ATTEST-001` MEDIUM, `AAK-OAUTH-008` LOW):
1,044 findings to 1,042.

**The 2026-12-25 run changes one rule's severity; the slice and its 1,044 findings
are the same.**
`AAK-MCP-001` reports a remote server whose config declares no credential or
recognised auth header at INFO from the config alone, and at CRITICAL only when
`aak scan --live` lists the server without sending a credential. A server that
follows the MCP authorization specification declares no credential either, so
the config cannot tell it from an open one. The benchmark makes no network call,
so the slice's one HIGH/CRITICAL finding, an `AAK-MCP-001` finding hand-judged a
true positive on 2026-09-03, is INFO now and outside this benchmark's scope (see
the scope limitation). Every earlier run and its rate is in the History table.

**The 2026-10-15 run changes the harness, not the slice or the result.** For
State of MCP report v1.1 each config is scanned as `.mcp.json`, the name every
scanner reads (the harness wrote `config.mcp.json`, which the supply-chain scanner
and the CVE pin table never open), a registry config launches the package version
its record states instead of an unpinned `npx -y <package>`, and
`AAK-TRANSPORT-003` reads the `"type": "sse"` the conversion writes. That run's
slice was the same 536 servers as before, and its one HIGH/CRITICAL finding was
the same finding with the same verdict. Only lower severities moved: see the
findings profile. The slice held 535 servers from 2026-12-07, when the
CVE-2026-144950 pin took one out, and 534 from 2026-12-26 (see the History table).

**The 2026-09-03 run, which set the rate this page stated until 2026-12-25,
changed no rule.** The 2026-08-24
measurement left 2 false positives and 1 ambiguous verdict, and all three were
corpus-attributable: root cause B below. Regenerating the manifest from the same cached 2026-07-26
registry snapshot clears all three. 3 of 1,641 configs change, 0 `auth_mode`s
change, the slice stays at 536, and `AAK-MCP-001` is untouched — so the rate
moves for exactly one reason, which is what the previous run said it wanted and
deliberately would not bundle.

The 2026-08-24 numbers, untuned and post-fix, stay in [`triage.md`](triage.md)
and the history table below; this page's body states only the run it reports.
That run was itself a large regression against the rate published on 2026-07-22,
for a reason worth keeping on the record: **that rate was never re-measured after
the corpus grew.** The manifest went from 1,374 to 1,641 registry servers and the
benign slice from 368 to 536, and nothing re-ran the benchmark. The published
number described a slice that no longer existed. There is now a drift guard
(`make fp-check`) so that cannot recur silently.

### How to read the badge

The README badge reads `benign-slice 534 MCP configs · 0 HIGH/CRIT findings, 0
false`. The two parts answer different questions and both are needed:

- **534** is how many benign MCP server configs were scanned. This is the sample
  size of the *measurement*, and "MCP" is its scope: see the last limitation.
- **0 HIGH/CRIT findings, 0 false** is how many HIGH/CRITICAL findings those 534
  configs raised, and how many of them were wrong. With none raised there is no
  rate to state, only the count.

Until 2026-12-25 the badge read `1 HIGH/CRIT finding, 0 false`. The 2026-07-22
badge read `0/1 (n=1)`, which reads as "one thing was tested." It was not: 368
configs were tested and exactly one high-severity finding came out of them. The
label carries the slice size, so the sample size is not recoverable only by
opening this file, and the counts replace a fraction that read as a rate measured
on a sample of one.

## Method

### Reuse, not reimplementation

The benchmark runs the shipped engine; it contains no scanner or scorer of its
own. It reuses:

- `agent_audit_kit.engine.run_scan` — the scan entrypoint the `scan` CLI drives.
- `agent_audit_kit.rules.builtin.RULES` — rule titles, severities, families.
- the committed corpus manifest
  `research/state-of-mcp-2026/corpus/registry-slice-2026-07-26.json` (1,641 servers,
  fetched 2026-07-26 from `https://registry.modelcontextprotocol.io/v0/servers`). That
  walk stopped at its 40-page cap, so the 1,641 are the registry's first 40 pages in
  name order (`ac.` to `com.clauxel.`), not the whole registry; the slice below is
  drawn from them.

### Pre-registered benign predicate

A server is in the benign slice iff ALL hold (pre-registered in `corpus.py`, where
the `PREDICATE` string has been byte-identical since its first commit
[`412575c`](https://github.com/sattyamjjain/agent-audit-kit/commit/412575c) / #476 —
so "pre-registered" is a checkable claim about git history, not an assurance):

1. It is an **official MCP Registry** latest-version server.
2. Its registry status is **active**.
3. It **declares an auth mode** — `static-credential`, `header-nonsecret`, or
   `local-stdio` (i.e. not `none`/`unknown`).
4. It is **not in any CVE/advisory feed AAK ships** (`data/vuln_db.json` package
   names + the CVE version-pin package names).

"Benign" is a property of the server's own published metadata. It is **not**
defined as "AAK found nothing" — that would make the measurement circular.

**Resulting n = 534**: 1,641 upstream servers → 603 active with a declared auth
mode → 69 excluded for appearing in a shipped CVE feed → **534**. By auth mode:
399 static-credential, 134 local-stdio, 1 header-nonsecret. By transport: 398
streamable-http, 132 stdio, 4 sse.

The predicate is unchanged from 2026-07-20. It was **not** adjusted in this run —
loosening a pre-registered predicate after seeing the result is the failure mode
the pre-registration exists to prevent.

**Stars substitution (honesty).** The commonly-suggested "repo ≥ N stars"
conjunct is *not* used: neither the MCP Registry API nor the cached raw data
exposes GitHub stars or a repository URL, and fetching stars for hundreds of
repos would require a networked GitHub-API pass — this benchmark is offline by
construction. Predicate (1)+(2) is the offline curation proxy that stands in for
the stars signal.

### Provenance

[`benign-slice.json`](benign-slice.json) carries every server in the slice with
its registry provenance: `name`, `version`, `source_url` (the endpoint the server
publishes), `registry_status`, `published_at`, `auth_mode`, `transport`, and the
`fetched_at` date of the snapshot. Corpus-level provenance — the upstream API URL
and fetch date — is carried at the top of the file. `make fp-check` fails if it
drifts from a fresh derivation.

## Findings profile (n = 534)

1,042 findings total (1.95 per config), almost all low-severity / advisory:

| Severity | Findings |
|----------|---------:|
| critical | 0 |
| high | 0 |
| medium | 673 |
| low | 368 |
| info | 1 |

### Noisiest rules overall (all severities)

| Rule | Severity | Findings | Note |
|------|:--------:|---------:|------|
| `AAK-MCP-ATTEST-001` | MEDIUM | 534 | Advisory-posture rule — fires on every config (no attestation); excluded from the report headline as advisory. |
| `AAK-OAUTH-008` | LOW | 368 | Expected on static-credential servers (no RFC 9728 discovery). |
| `AAK-MCP-005` | MEDIUM | 122 | `npx`/`uvx` fetch-and-execute — a real supply-chain pattern, MEDIUM. |
| `AAK-SUPPLY-001` | MEDIUM | 8 | A `docker`/`podman run` image with no `@sha256` digest (from 2026-11-29): a tag moves, a digest does not. |
| `AAK-MCP-006` | MEDIUM | 4 | Advisory-posture. |
| `AAK-TRANSPORT-003` | MEDIUM | 4 | Deprecated SSE transport (`"type": "sse"`, or `/sse` in the URL). |
| `AAK-AIACT50-001` | MEDIUM | 1 | EU AI Act Art. 50 transparency evidence; the pack reads `.mcp.json` only. |
| `AAK-MCP-001` | INFO | 1 | INFO from the config alone since 2026-12-25; until then CRITICAL, the only HIGH/CRITICAL rule that fired, and adjudicated below. |

On 2026-12-25 `AAK-MCP-001` became INFO from the config alone, so the slice's one
CRITICAL finding is INFO and none is HIGH or CRITICAL; the total stays 1,044. On 2026-11-29 eight configs that launch a container image by tag (or untagged) gained
`AAK-SUPPLY-001` (MEDIUM), 1,038 → 1,046; HIGH/CRITICAL did not move. On 2026-12-07
the slice lost `ai.synchronex/mcp-proxy`: the CVE-2026-144950 pin names PyPI `mcp-proxy`,
and predicate (4) excludes a server named after any pinned package, even another project
of that name. Its two MEDIUM findings (`AAK-MCP-ATTEST-001`, `AAK-MCP-005`) went with it,
1,046 → 1,044; HIGH/CRITICAL did not move. On 2026-12-26 the CVE-2026-158812 pin, which
names PyPI `mcp-workspace`, took out `ai.moxt/mcp-workspace` the same way, with one MEDIUM
and one LOW finding (`AAK-MCP-ATTEST-001`, `AAK-OAUTH-008`): 1,044 → 1,042.

Total findings fell from 1,158 on 2026-09-03 to 1,038, all of it below HIGH.
The 123 package configs lost `AAK-MCP-007` (LOW, no version pin): they now launch
the release their registry record states, which satisfies `AAK-SUPPLY-001` too.
One config gained `AAK-AIACT50-001` (MEDIUM), from a scanner the old file name
hid, and two SSE servers gained `AAK-TRANSPORT-003` (MEDIUM), which now reads the
`type` key. On 2026-09-03 the corpus fix had moved 3 findings without removing any: the
three configs that regained their declared `Authorization` header stopped firing
`AAK-MCP-001` (CRITICAL, 4 → 1) and started firing `AAK-OAUTH-008` (LOW, 366 → 369),
the expected posture finding for a static-credential server with no RFC 9728
discovery.

The MEDIUM count is inflated by one advisory rule (`AAK-MCP-ATTEST-001`) that
fires on every config by design; it is not an exploitable misconfiguration.
Until 2026-12-25 only `AAK-MCP-001` produced HIGH/CRITICAL findings here, so it was
the whole of the FP surface; at INFO it is outside it, and no rule produces a
HIGH/CRITICAL finding on the slice.

## Adjudication (single rater, 2026-09-03)

Full table in [`triage.md`](triage.md). Summary:

| # | Rule | Config | Verdict | Reason |
|--:|------|--------|:------:|--------|
| 1 | `AAK-MCP-001` | `ai.spala/public-mcp` | TP | Only header is `Accept`; genuinely no auth (server named `public-mcp`). |

One finding, one verdict. That finding is INFO from the 2026-12-25 run, which
this benchmark does not adjudicate, so the verdict no longer counts toward a rate;
it stays here and in [`triage.md`](triage.md) as the record of the runs it
judged. The three entries that made up the 2026-08-24
denominator are gone from the numerator *and* the denominator, because the
configs they fired on no longer misrepresent their servers:

| Was | Config | 2026-08-24 verdict | Now |
|----:|--------|:------------------:|-----|
| 2 | `co.curie/commerce` | **FP** | No longer fires — config carries the `Authorization` header the server declares on remote 1. |
| 3 | `co.huggingface/hf-mcp-server` | **FP** | No longer fires — same; remote 0 is the `?login` OAuth entry point. |
| 4 | `app.thoughtspot/mcp-server` | ambiguous | No longer fires — the record resolves to the `/bearer/mcp` remote, which declares `Authorization` + `X-TS-Host`. |

The ambiguous verdict is worth a line of its own. It was ambiguous because the
July snapshot could not be re-verified against a live registry that had since
moved on. Re-deriving from the **cached snapshot** rather than from the live
registry settles it without needing the live record at all: the auth was in the
July data the whole time, on a remote the converter was not reading.

Cleared by the earlier 2026-08-24 rule fix, and recorded in
[`triage.md`](triage.md): `ai.velarion/company-intelligence`
(`X-Velarion-Agent-Token`) and `br.com.signdocs/mcp-server`
(`X-SignDocs-Client-Id` + `-Client-Secret`).

### Two root causes, and only one of them is the scanner

**A. Scanner gap — FIXED in this run.** [#475](https://github.com/sattyamjjain/agent-audit-kit/issues/475)
extended `AAK-MCP-001` from `Authorization`/`Bearer` to the `X-*-Key` /
`*-API-Key` family. Real vendors also authenticate with `-Token`, `-Secret`, and
client-credential *pairs*. The 2026-07 fix generalised one suffix and stopped —
which is why the same class of false positive came back the moment the slice
grew. The family now covers `-key`/`-token`/`-secret`. Measured across the whole
1,641-config corpus the change silences **exactly the 2 offending configs and
nothing else** (1,046 → 1,044 firing, 0 newly firing), so it did not buy a lower
false-positive rate with false negatives. A bare `client_id` and
`X-CSRF-Token`/`X-XSRF-Token` are deliberately still *not* treated as auth.

**B. Benchmark gap — CLOSED in this run (the 2 FPs and the 1 ambiguous).**
`fetch_registry._to_config()` built the scannable config from `remotes[0]` only.
A server that publishes an anonymous or login entry point first and its
credentialled endpoint second lost its declared auth in conversion. AAK was then
correct about the config it was handed and wrong about the server. That is why
these were counted as false positives rather than excused: the finding text
makes a claim about the *server*.

`_to_config()` was fixed on 2026-08-24 to convert the first remote that
*declares headers*, but the committed manifest predated the fix, and the
regeneration was deliberately held back so that a precision fix and a corpus
refresh would not move the number at the same time. This run does the
regeneration on its own, and the deferral is what makes it auditable.

The refresh is re-derived from the **cached 2026-07-26 registry pages** — the
same snapshot the committed manifest was built from — not from the live
registry. That matters for comparability: `fetched_at` stays 2026-07-26, the
upstream server count stays 1,641, the benign slice stays 536, and the only
thing that moves is the conversion. Measured across the whole corpus the change
touches **3 of 1,641 configs and 0 `auth_mode`s**, and the patched manifest was
asserted equal to a full re-derivation from cache, so nothing else drifted in
under cover of the fix.

The three: `co.curie/commerce` and `co.huggingface/hf-mcp-server` each declare
`Authorization` on remote 1, and `app.thoughtspot/mcp-server` resolves to a
`/bearer/mcp` remote declaring `Authorization` + `X-TS-Host`.

`tests/test_registry_corpus_auth_consistency.py` now asserts the invariant that
would have caught this from the committed data alone: **no server labelled
`static-credential` may have a config with no auth header.** That is the guard
the class was missing — `_to_config` and `_auth_mode` read the same record and
disagreed about it, and nothing compared their answers.

## Instruction-file slice (pending adjudication)

The rules that read `CLAUDE.md`, `AGENTS.md` and the other instruction files are
measured on a separate benign slice, built the same way as this one: a pinned
corpus, a pre-registered predicate, the shipped engine, and a human adjudication
no script writes. Its page is
[`instruction_files/RESULTS.md`](instruction_files/RESULTS.md). Its findings are
listed for adjudication and not yet adjudicated, so it states no false-positive
rate, and neither does this page.

## Limitations (stated plainly)

- **"Benign" is a proxy.** A declared-auth, active, non-CVE registry server is a
  reasonable stand-in for "correctly configured," but it is not ground truth —
  some of these servers may be misconfigured in ways not visible in their
  registry metadata, and some flagged issues may be real.
- **Single rater, no inter-rater agreement.** All verdicts are the maintainer's.
  There is no second independent adjudicator, so no agreement statistic is
  reported.
- **No adjudication denominator.** The *slice* is large, but from 2026-12-25 it
  provokes no HIGH/CRITICAL finding, so this run states a count and no
  false-positive rate. Until then it provoked one, adjudicated a true positive,
  and a single finding leaves the rate's interval wide (see History).
- **Config-level + conversion fidelity.** Registry servers are converted to
  `.mcp.json` shape from their `remotes`/`packages` metadata, one remote per
  server: the **first remote that declares headers**, or the first remote when
  none does. A package server launches the version its record states (since
  2026-10-15; before that the conversion dropped it), and each config is scanned
  as `.mcp.json`. It was the first remote only until the 2026-08-24 fix (root cause B
  above). A server whose first header-declaring remote is not the one carrying
  its credential is still under-represented, and its other remotes are not
  scanned at all.
- **Snapshot vs live drift.** The manifest is a 2026-07-26 snapshot, and servers
  republish after it, so a finding describes a server as it was on that date.
  `app.thoughtspot/mcp-server`, adjudicated ambiguous on 2026-08-24 for exactly
  this reason, now resolves from the cached snapshot to its `/bearer/mcp`
  remote and no longer fires.
- **Scope is HIGH/CRITICAL.** MEDIUM/LOW findings (the bulk of the volume) are not
  adjudicated here; this measures the false-positive rate of the severities that
  drive operational action.
- **MCP server configs only.** The slice is built from MCP Registry server
  records, so the rate covers MCP server configs and nothing else. Instruction
  files (`CLAUDE.md`, `AGENTS.md` and the like) are not in it; they have their
  own slice, [`instruction_files/`](instruction_files/RESULTS.md), built from the
  930-repository corpus of the outside report
  ([#771](https://github.com/sattyamjjain/agent-audit-kit/issues/771)) that
  exposed `AAK-AGENT-002` on them, fixed in v0.6.8. That slice is pending
  adjudication. There is no number for instruction files yet. Until there is,
  the HIGH and CRITICAL instruction-file rules (`AAK-AGENT-001`, `-003` and
  `-006`) report at their severities but do not fail a build (`--fail-on`,
  `--ci`, the GitHub Action, the pre-commit hook); from v0.6.8, when that was
  promised, to v0.6.36 they did.

## History

| Run | Slice | HIGH/CRIT | FP / adjudicated | Rate | Note |
|-----|------:|----------:|-----------------:|-----:|------|
| 2026-07-20 | 368 | 4 | 2 / 4 | 50.0% | Custom API-key headers unrecognised. |
| 2026-07-22 | 368 | 1 | 0 / 1 | 0.0% | Post-#475: `X-*-Key` family recognised. |
| 2026-08-24 | 536 | 6 | 4 / 6 | 66.7% | Slice grew 368→536; `-Token`/`-Secret` families unrecognised, plus 2 first-remote conversion artifacts. **Untuned.** |
| 2026-08-24 (post-fix) | 536 | 4 | 2 / 4 | 50.0% | Header family extended to `-token`/`-secret`. Both remaining FPs are corpus conversion artifacts that clear on the next `make corpus`. |
| 2026-09-03 | 536 | 1 | 0 / 1 | 0.0% | Corpus regenerated from the cached 2026-07-26 snapshot with the fixed `_to_config`. **No rule changed.** 3/1,641 configs moved, 0 `auth_mode`s; the 2 FPs and the 1 ambiguous all clear. Wilson 95% CI [0.0%, 79.3%]. |
| 2026-10-15 | 536 | 1 | 0 / 1 | 0.0% | Report v1.1 harness: scanned as `.mcp.json`, package configs launch their stated version. The HIGH/CRITICAL finding and its verdict are unchanged; total findings 1,158 → 1,038, all below HIGH. |
| 2026-11-29 | 536 | 1 | 0 / 1 | 0.0% | `docker`/`podman run` images without an `@sha256` digest are `AAK-SUPPLY-001` (MEDIUM): 8 configs, total findings 1,038 → 1,046. The HIGH/CRITICAL finding and its verdict are unchanged. |
| 2026-12-07 | 535 | 1 | 0 / 1 | 0.0% | The CVE-2026-144950 pin names PyPI `mcp-proxy`, and predicate (4) drops a server named after a pinned package, so `ai.synchronex/mcp-proxy`, another project, left the slice with its two MEDIUM findings (1,046 → 1,044). **No rule changed what it reports on the slice.** The HIGH/CRITICAL finding and its verdict are unchanged. |
| 2026-12-25 | 535 | 0 | 0 / 0 | n/a | `AAK-MCP-001` is INFO from the config alone and CRITICAL only when `aak scan --live` lists the server without sending a credential, so the slice's one CRITICAL finding is INFO: HIGH/CRITICAL 1 → 0, nothing to adjudicate, no rate. Total findings stay 1,044. The 2026-09-03 verdict judged that finding and no longer counts. |
| 2026-12-26 | 534 | 0 | 0 / 0 | n/a | The CVE-2026-158812 pin names PyPI `mcp-workspace`, and predicate (4) drops a server named after a pinned package, so `ai.moxt/mcp-workspace`, another project, left the slice with its two findings, one MEDIUM and one LOW (1,044 → 1,042). **No rule changed what it reports on the slice.** |
