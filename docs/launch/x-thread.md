# X (Twitter) launch thread — 8 tweets

Post same Tuesday as HN, ~1h after HN submission.

---

**1/ Hook: the Index, then one bug class.**

141 is the 2026-12-15 snapshot; read the latest total from the site's
`data/history.json` before you post.

> We grade 141 public MCP servers every week.
>
> One bug class we check for: auth middleware on /mcp, none on
> /mcp_message, the same handler behind both. That's CVE-2026-33032.
>
> (thread)

[attach screenshot of per-server grade card, name redacted]

---

**2/ What we built**

> agent-audit-kit — OSS static scanner for MCP-connected AI agents.
>
> Same findings for the same input, every run. SARIF for the GitHub Security tab.
> Compliance evidence for EU AI Act Article 15, SOC 2, ISO 27001/42001,
> HIPAA, NIST AI RMF.
>
> No account, no cloud, no LLM calls. `pip install agent-audit-kit`.

---

**3/ Why it matters**

> EU AI Act high-risk duties apply from Dec 2 2027 for Annex III
> systems, after the Digital Omnibus moved them. If your agent pipeline
> is one, Art. 15(1) asks for accuracy, robustness and cybersecurity.
>
> A grep against your code isn't evidence. A scanner that maps findings
> to the article IS. That's the wedge.

---

**4/ The leaderboard**

> We publish the MCP Security Index weekly.
>
> • Per-server grade cards (A–F)
> • Rule-level findings stay private until 90 days after we notify the maintainer
> • Grades and data: sattyamjjain.github.io/agent-audit-kit
>
> Maintainer fixes it sooner? The detail goes out with the next weekly
> snapshot, with a thank-you credit.

---

**5/ Public CVE-response ledger**

> Newly disclosed MCP CVEs are triaged and turned into rules as they
> land (a watcher reads NVD and OSV). Every one we cover is logged with
> its rule ID and ship date in CHANGELOG.cves.md.
>
> Sigstore-signed rule bundles, so enterprise users can pin + verify
> without a vendor account.

---

**6/ Scoped for 2026 reality**

> • AAK-OAUTH-* — MCP spec 2025-11-25 mandatory PKCE+S256
> • AAK-HOOK-RCE-* — CVE-2025-59536 family
> • AAK-SKILL-* — ToxicSkills dataset (1,467 poison payloads)
> • AAK-MARKETPLACE-* — .claude-plugin/marketplace.json
> • AAK-ROUTINE-* — Claude Code Routines (Apr 14)
> • AAK-TASKS-* — MCP Tasks primitive (SEP-1686)

---

**7/ Why deterministic**

> Reproducible CI runs.
> No data leaves the repo (air-gap friendly for defense/finance/healthcare).
> An EU AI Act auditor can read the rule. They cannot read an LLM.
>
> We keep an optional --llm-scan flag for semantic tool-description
> checks. The moat is deterministic.

---

**8/ Get it**

> • Repo: github.com/sattyamjjain/agent-audit-kit
> • Leaderboard: sattyamjjain.github.io/agent-audit-kit
> • VS Code Marketplace: agent-audit-kit
> • GitHub Action: uses: sattyamjjain/agent-audit-kit@v0.7.12
>
> Apache-2.0. No strings.

---

## Do / don't

- ✅ Post during 12:00–17:00 UTC (paper arXiv:2511.04453 optimal window).
- ✅ Reply to every serious question.
- ✅ Tag @OWASP when discussing MCP Top 10 coverage.
- ❌ Don't name-call specific vulnerable servers in the thread. Lead
     with the class of issue, not the victim.
- ❌ Don't use emoji-heavy "launch" templates. Technical audience.
- Set the Action pin in 8/ to the newest release tag before you post.
  The release sync leaves `docs/launch/` alone, so it will not move on its own.
