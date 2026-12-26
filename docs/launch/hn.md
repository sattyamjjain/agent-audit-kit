# Show HN draft

**Title (≤80 chars):**
> Show HN: We grade 141 public MCP servers every week. Here's the leaderboard

141 is the 2026-12-15 snapshot. Read the latest total from the site's
`data/history.json` before you post, here and in the first comment.

**URL:**
> https://sattyamjjain.github.io/agent-audit-kit/ (the index, not the repo)

**Text body:** leave blank (URL post — HN prefers clean URL submissions).

**When to submit:** Tuesday, 13:00 UTC. Do NOT submit on a Friday.

## First comment (post immediately after submission)

> Hi HN, maintainer here.
>
> Why this exists: MCP, Anthropic's Model Context Protocol, is now the
> common way AI agents call tools, and new CVEs against MCP servers keep
> coming. Snyk bought Invariant Labs in June 2025 and owns "scan your MCP
> pipeline" commercially. I wanted an open-source scanner that runs offline
> and gives compliance evidence from the same scan: SARIF, OWASP MCP Top 10,
> EU AI Act Article 15, SOC 2, ISO 27001 / 42001, HIPAA and NIST AI RMF.
>
> agent-audit-kit is that. It gives the same findings for the same input
> on every run, with no cloud and no account. Apache-2.0.
>
> The leaderboard: every week we scan the public MCP servers a GitHub crawl
> finds (141 in the 2026-12-15 snapshot) and publish a grade card for each.
> Rule-level detail stays private until 90 days after we notify the
> maintainer, or until they ship a fix. The goal is to apply the same
> "npm audit" public-feedback pressure to the MCP ecosystem.
>
> Happy to answer anything — rules, scoring, the 2026 CVE wave, why
> deterministic > LLM-assisted, why we're not chasing Snyk on
> multi-model analysis.

## Canned answers (expect these questions)

- **"How is this different from Snyk Agent Scan?"**
  → No auth, no cloud, compliance-evidence output, India DPDP +
  Singapore framework + EU AI Act Article 55. Deterministic, so CI
  runs are reproducible. public CVE-response ledger we maintain.
- **"Does it use an LLM?"**
  → No. The moat is deterministic rules. We keep an optional
  `--llm-scan` flag for semantic tool-description checks, but a default
  scan runs no model: config checks, patterns, version pins for known
  CVEs and data flow through tool handlers.
- **"What's your false-positive rate?"**
  → We publish it. On a benign slice of 534 public MCP configs, AAK raises
  no HIGH/CRITICAL finding, so there's no rate to quote. Until December it
  raised one, and the hand check found it correct. That rule (AAK-MCP-001)
  is INFO now unless --live lists the server without a credential. Method
  and verdicts: benchmarks/false_positive/RESULTS.md.
  Maintainers get the rule-level detail first and can challenge it; we
  update rules, not findings.
- **"Why not upstream to Snyk?"**
  → Snyk Agent Scan is open source too (Apache-2.0), but it needs a
  SNYK_TOKEN and sends server configs and tool descriptions to Snyk's API.
  AAK needs neither. Our rule bundles are Sigstore-signed and downloadable
  (`rules.json`), so enterprise users can pin + verify without a vendor
  account.
- **"Where does the rule set come from?"**
  → A watcher reads NVD and OSV for the agent and MCP packages we track,
  and every CVE we turn into a rule is logged in CHANGELOG.cves.md. OWASP
  MCP Top 10 and OWASP Agentic 2026 for the general rules. The MCP
  authorization spec (2025-11-25 and 2026-07-28) for the OAuth rules.
- **"Why deterministic?"**
  → Three reasons. (1) Reproducible CI. (2) No data leaves the repo
  — important for defense, finance, healthcare. (3) Auditor
  evidence: when an EU AI Act auditor asks "how do you know the rule
  fired correctly?", we can show them the pattern. An LLM can't.

## Do / don't

- ✅ Stay in the thread for 4 hours after submission.
- ✅ Answer every top-level comment.
- ✅ Link to the 90-day disclosure policy when someone asks about
  finding a specific server by name.
- ❌ Do not rush to write "thanks!" on every upvote — engage substantively.
- ❌ Do not submit on a Friday or weekend.
- ❌ Do not use the literal "Show HN:" prefix if you'd rather lead
  with the data hook; per the Launch-Day Diffusion paper (arXiv
  2511.04453), "Show HN:" has no statistical lift after controlling for
  time-of-day.
