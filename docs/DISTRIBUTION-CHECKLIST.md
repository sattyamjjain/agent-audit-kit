# Distribution Checklist — State of MCP Security 2026

Manual launch checklist + **ready-to-post copy** for the data report
([`research/state-of-mcp-2026/REPORT.md`](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/),
with score-calibration detail in
[`PREVALENCE.md`](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/PREVALENCE/)).
**Nothing here auto-posts.** Copy, sanity-check the links, post one surface at a
time, reply to comments.

**Canonical numbers (from `results.json`, report version 1.10 — do not round):**
2,303 distinct configs · 51.5% (1,186) with a critical finding · median grade B
(top 10% A) · top misconfig = a config that declares **no credential or
recognised auth header** for a remote server (`AAK-MCP-001`, critical, 50.6%; it
reads the config alone) · 50.6% (1,166) declare no credential for a remote server · 19.5% (450)
`npx`/`uvx` fetch-and-execute · 12.9% (296) launch a package with no pinned
version · 69.4% (1,598) trip OWASP MCP07 (insufficient authentication &
authorization). Static, offline, deterministic.

Report link: `https://github.com/sattyamjjain/agent-audit-kit/blob/main/research/state-of-mcp-2026/REPORT.md`

---

## 1. Show HN — post Tue or Wed, ~8–9am ET

**Title:**
```
Show HN: I scanned 2,303 public MCP server configs; 51% declare no credential for a remote server
```

**First comment (post immediately, as author):**
```
I run an open-source static scanner for MCP/agent configs (agent-audit-kit,
Apache-2.0). I took 2,303 distinct public MCP configs — a GitHub crawl plus the official
MCP Registry's latest-version servers — and scanned each one offline and
deterministically: no cloud, no LLM, same input gives the same result.

Headline: 50.6% (1,166 of 2,303) declare no credential or recognised auth header
for a remote server. That's the single most common finding, and it's
critical-severity. The scan reads the config alone, so a server that runs OAuth
when the client connects counts too: when I probed the 1,311 hits behind the
report's first version, 514 turned an unauthenticated client away and 448 let it
in. Those 448 line up with Knostic's separate finding that 119 of 119 exposed
servers they probed allowed unauthenticated tool-listing. 51.5% carry at least one
critical finding overall; the median config still grades a B. Another common
issue is more boring and fixable: 12.9% launch a package with no pinned version.

I tried to keep it honest: the sample skews to public repos and registry
latest-version entries, static analysis over- and under-counts, auth posture is
inferred from declared config (not a live probe), and I say "2,303 configs", not
"the MCP ecosystem". Full method + the exact command to reproduce it is in the
report.

Not trying to replace runtime tools like Snyk agent-scan — this is the
static/CI/offline angle. You can scan your own in 30s: pip install
agent-audit-kit && agent-audit-kit scan .

Report: <report link>
Repo: https://github.com/sattyamjjain/agent-audit-kit
```

- [ ] Posted Tue/Wed AM. Do NOT gate the data behind email. Reply for ~3h.

---

## 2. r/netsec — research framing, tool name in body not title

**Title:**
```
The State of MCP Security 2026: 2,303 public MCP configs scanned (data + reproducible method)
```

**Body:**
```
MCP servers are proliferating and the config hygiene is rough. I scanned 2,303
distinct public MCP configs — a GitHub crawl plus the official MCP Registry's
latest-version servers — with an offline, deterministic static analyzer and
aggregated the results.

Headline: 50.6% (1,166 of 2,303) declare no credential or recognised auth header
for a remote server (critical severity, the single most common finding). That is
read from the config alone: a server that runs OAuth when the client connects has
no credential there either, and a live probe of the report's first-version hits
found 514 of 1,311 turning an unauthenticated client away. 51.5% carry at least one
critical finding; median grade B. Mapped to the OWASP MCP Top 10, 69.4% trip
MCP07 (insufficient authentication & authorization). Other common issues: npx/uvx
fetch-and-execute at launch (19.5%), a package launched with no pinned version
(12.9%), secret inlined in the config env block (1.2%).

Method and raw aggregate (results.json) are committed; there's an exact
reproduce command (`make report`, offline + byte-deterministic). The scanner is
open source (agent-audit-kit, Apache-2.0); I've kept the caveats in the report (sample
skew, static over/under-count, inferred-from-config auth posture, N=2,303 is a
sample).

Report + data + method: <report link>
```

- [ ] r/netsec removes product posts — this passes as original research because
      it is. Link `REPORT.md` + `results.json`; keep the tool name out of the title.

---

## 3. OWASP GenAI / MCP Top 10 working group

Target: `github.com/OWASP/www-project-mcp-top-10` (Phase-3 beta, accepts
real-world data). Open a Discussion first, not a cold PR.

**One-paragraph note:**
```
Sharing real-world prevalence data that may be useful evidence for the MCP Top
10. I statically scanned 2,303 distinct public MCP server configs (offline,
deterministic; method + raw results committed and reproducible). Mapped to the
current list: 69.4% of configs trip MCP07 (insufficient authentication &
authorization), and 50.6% declare no credential or recognised auth header for a
remote server (critical, the single most common finding). That reads the config
alone; when I probed the 1,311 hits behind the report's first version, 448 accepted
an unauthenticated client, which is the part Knostic's 119-of-119
unauthenticated-tool-listing finding corroborates from the deployment side. 20.3%
trip MCP04, the supply-chain risk (12.9% launch a package with no pinned
version). Happy to contribute the dataset or a category-by-category breakdown.
Report: <report link>
```

- [ ] Contribute *data*, not a tool plug. Permalink to the merged report commit.

---

## 4. awesome-mcp-security PR

- [ ] `Puliczek/awesome-mcp-security` has no agent-audit-kit entry. The pull
      request for the scanner,
      https://github.com/Puliczek/awesome-mcp-security/pull/217, was closed
      without merging on 2026-11-30, and the list wants 50 stars before it
      takes a tool. `launch/awesome-list-prs/puliczek-awesome-mcp-security.md`
      submits this report instead, which has no star bar.
- [ ] If adding to another list, one factual line, follow that repo's
      CONTRIBUTING (dated template / alphabetical / new-on-top as required):
      *"agent-audit-kit — offline SAST scanner for MCP/agent pipelines; OWASP
      Agentic + MCP Top-10; SARIF + compliance reports."*

---

## 5. Cross-references (after 1 & 2 are live)
- [ ] Cross-link Show HN ↔ r/netsec for credibility.
- [ ] Drop the report link where a "security" note is welcome (PulseMCP, Glama)
      — passive, not spammy.

---

## Guardrails
- Every number must trace to `results.json`. External figures stay attributed
  (Knostic, the 2,614-server survey).
- No paywall, no email gate, no cloud upload of anyone's configs — the pitch is
  offline/deterministic; don't undercut it.
- If a maintainer whose config is graded asks for a fix window, honor the 90-day
  coordinated-disclosure policy (`docs/disclosure-policy.md`).
- Replace `<report link>` with the real URL before posting.
