# Black Hat Briefings — submission skeleton (State of MCP Server Authentication)

> **DO NOT SUBMIT AS-IS.** Black Hat prohibits LLM-generated submission text.
> This file is a factual skeleton: numbers are pre-filled and verified against
> `results.json` / `REPORT.md`; every prose block is marked
> `<-- rewrite this paragraph in your own words before submitting>`. Rewrite each
> block by hand before pasting into the Briefings CFP form.
>
> **CFP deadline: 2026-07-22 23:59 GMT.**

- **Track:** Briefings (research)
- **Suggested tracks:** AI, ML & Data Science · Application Security
- **Based on:** `REPORT.md` (scan date 2026-07-19), corpus of 1,374 distinct public MCP configs
- **Published report:** https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/ (live corpus; the figures above are the
  dated 2026-07-19 basis this skeleton was written against, kept as-is)
- **One-page PDF:** https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/state-of-mcp-security-2026.pdf

## Title (pick one, then rewrite)

`<-- rewrite this line in your own words before submitting>`
Working title: "The State of MCP Server Authentication: what 1,374 public
configs say about the 2026-07-28 auth spec."

## Abstract (prose block)

`<-- rewrite this paragraph in your own words before submitting>`

Skeleton of verified facts to draw from (each carries n / denominator):
- Corpus: **1,374 distinct public MCP server configs** — 664 GitHub-crawled +
  710 official MCP Registry latest-version servers — deduped by content, scanned
  offline and deterministically. Provenance committed; every number reproducible
  from the manifest.
- **35.1% (482/1,374)** declare a remote MCP server with **no authentication**.
- **0% (0/1,374)** use RFC 9728 Protected Resource Metadata discovery — the
  discovery mechanism the ratified 2025-11-25 auth spec defines.
- **23.1% (318/1,374)** carry a credential field for a remote server, such as an
  `Authorization` header, in the config itself, and none of them uses RFC 9728
  discovery. The check reads the field, not its value. (An earlier line here said
  all 318 hardcode a static credential. That share was circular, since no config
  names RFC 9728 discovery, and report v1.7 withdrew it.)
- **36.0% (494/1,374)** carry at least one critical-severity finding; median
  config grades **B**.

## Key takeaways (bullets — keep as bullets)

1. The public MCP ecosystem is, in this sample, not structured for the ratified
   auth spec: discovery-based auth (RFC 9728) is at 0%, while 23.1% of configs
   set a credential field for a remote server in the config itself.
2. Migration exposure is asymmetric and partly unmeasurable from configs — stated
   honestly: the 2026-07-28 stateless-transport break has a **config-visible
   proxy** (deprecated SSE, 1.9%), but the `initialize`-handshake /
   `Mcp-Session-Id` and the 2027-07-28 Roots/Sampling/Logging/DCR removals are
   **runtime/server-code properties (0% measurable from configs)** and require
   server-source scanning.
3. The methodology is fully offline and deterministic; the report is a build
   artifact (`make report`) that cannot drift from the code.

## What's new / why accept (prose block)

`<-- rewrite this paragraph in your own words before submitting>`

Facts: prior MCP-security talks are largely qualitative or single-CVE. This is a
quantified, reproducible population study tied to a dated protocol deadline, with
explicit coverage/limitations rather than headline inflation.

## Methodology (bullets)

- Tool: AgentAuditKit (open source, MIT), 262 deterministic rules.
- Corpus: registry API (cursor pagination, cached) + GitHub crawl; content-dedup.
- Scoring: the same penalty-based A–F grade as the shipped `aak score`.
- Reproduce: `make report` (offline) → `results.json`; `fetch_registry.py` refreshes the corpus.

## Responsible disclosure (prose block)

`<-- rewrite this paragraph in your own words before submitting>`

Facts: aggregate-only; no server named. Per-server findings on the public MCP
Security Index follow a coordinated 90-day disclosure policy
(`docs/disclosure-policy.md`).

## Limitations (state plainly — do not omit)

- Sample = public registry + crawled configs, not the whole MCP population
  (private/enterprise servers absent; registry skews to published projects).
- Config-level, not runtime: cannot confirm a no-auth config points at a truly
  open live server; cannot measure runtime-negotiated capabilities.
- Point-in-time (2026-07-19 fetch, 710 of ~17k registry servers).
