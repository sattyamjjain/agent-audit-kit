# Distribution Checklist — State of MCP Security 2026

Manual launch checklist + **ready-to-post copy** for the data report
([`research/state-of-mcp-2026/REPORT.md`](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/),
with score-calibration detail in
[`PREVALENCE.md`](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/PREVALENCE/)).
**Nothing here auto-posts.** Copy, sanity-check the links, post one surface at a
time, reply to comments.

**Canonical numbers (from `results.json`, report version 2.0 — do not round):**
18,146 distinct configs · 41.1% (7,449) with a critical finding · median grade A
(top 10% A) · top critical misconfig = a config that declares **no credential or
recognised auth header** for a remote server (`AAK-MCP-001`, critical, 40.9%; it
reads the config alone) · 40.9% (7,426) declare no credential for a remote server · 45.1% (8,190)
`npx`/`uvx` fetch-and-execute, the most common finding of any severity · 3.6% (652) launch a package with no pinned
version · 47.8% (8,679) trip OWASP MCP07 (insufficient authentication &
authorization). Static, offline, deterministic.

Report versions before 2.0 read only the registry's first 40 pages and said 50.6%
of 2,303. Post neither figure.

Report link: `https://github.com/sattyamjjain/agent-audit-kit/blob/main/research/state-of-mcp-2026/REPORT.md`

---

## 1. Show HN — post Tue or Wed, ~8–9am ET

**Title:**
```
Show HN: I scanned 18,146 public MCP server configs; 41% declare no credential for a remote server
```

**First comment (post immediately, as author):**
```
I run an open-source static scanner for MCP/agent configs (agent-audit-kit,
Apache-2.0). I took 18,146 distinct public MCP configs, a GitHub crawl plus every
server in the official MCP Registry as of 26 July 2026, and scanned each one offline and
deterministically: no cloud, no LLM, same input gives the same result.

Headline: 40.9% (7,426 of 18,146) declare no credential or recognised auth header
for a remote server. That's the most common critical finding. The scan reads the
config alone, so a server that runs OAuth when the client connects counts too:
when I probed the 1,311 hits behind the report's first version (an earlier,
smaller corpus), 514 turned an unauthenticated client away and 448 let it in.
Those 448 line up with Knostic's separate finding that 119 of 119 exposed
servers they probed allowed unauthenticated tool-listing. 41.1% carry at least one
critical finding overall; the median config grades an A. The most common finding
is more boring and fixable: 45.1% fetch and run a package through npx/uvx at
launch, and 3.6% launch a package with no pinned version.

One correction up front: an earlier version of the report said 50.6%. Its
registry fetch stopped after 40 pages, so it only saw the first 1,641 servers in
name order. Version 2.0 scans the whole registry of that date.

I tried to keep it honest: the sample skews to public repos, the registry half
is the registry of one date (rebuilt in December, so servers deleted since are
missing), static analysis over- and under-counts, auth posture is inferred from
declared config (not a live probe), and I say "18,146 configs", not "the MCP
ecosystem". Full method + the exact command to reproduce it is in the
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
The State of MCP Security 2026: 18,146 public MCP configs scanned (data + reproducible method)
```

**Body:**
```
MCP servers are proliferating and the config hygiene is rough. I scanned 18,146
distinct public MCP configs, a GitHub crawl plus every server in the official MCP
Registry as of 26 July 2026, with an offline, deterministic static analyzer and
aggregated the results.

Headline: 40.9% (7,426 of 18,146) declare no credential or recognised auth header
for a remote server (critical severity, the most common critical finding). That is
read from the config alone: a server that runs OAuth when the client connects has
no credential there either, and a live probe of the report's first-version hits,
from an earlier and smaller corpus, found 514 of 1,311 turning an unauthenticated
client away. 41.1% carry at least one critical finding; median grade A. Mapped to
the OWASP MCP Top 10, 47.8% trip MCP07 (insufficient authentication &
authorization). Other common issues: npx/uvx fetch-and-execute at launch (45.1%,
the most common finding of any severity), a package launched with no pinned version
(3.6%), secret inlined in the config env block (0.2%). An earlier version of the
report said 50.6%: its registry fetch stopped after 40 pages, and version 2.0
corrects that.

Method and raw aggregate (results.json) are committed; there's an exact
reproduce command (`make report`, offline + byte-deterministic). The scanner is
open source (agent-audit-kit, Apache-2.0); I've kept the caveats in the report (sample
skew, static over/under-count, inferred-from-config auth posture, N=18,146 is a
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
10. I statically scanned 18,146 distinct public MCP server configs (offline,
deterministic; method + raw results committed and reproducible). Mapped to the
current list: 47.8% of configs trip MCP07 (insufficient authentication &
authorization), and 40.9% declare no credential or recognised auth header for a
remote server (critical, the most common critical finding). That reads the config
alone; when I probed the 1,311 hits behind the report's first version, from an
earlier and smaller corpus, 448 accepted an unauthenticated client, which is the
part Knostic's 119-of-119 unauthenticated-tool-listing finding corroborates from
the deployment side. 47.2% trip MCP04, the supply-chain risk (45.1% fetch and run
a package at launch, and 3.6% launch a package with no pinned version). Happy to contribute the dataset or a category-by-category breakdown.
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
