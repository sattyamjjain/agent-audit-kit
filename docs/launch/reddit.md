# Reddit submission drafts

Post on the same Tuesday as HN but wait 30–60 minutes after the HN
submission so mods don't mark them as cross-post spam. `/r/netsec` is
the #1 channel for this repo.

## r/netsec

**Title:**
> We grade 141 public MCP servers every week. Here's the open-source
> scanner and the leaderboard.

141 is the 2026-12-15 snapshot; read the latest total from the site's
`data/history.json` before you post.

**Body:**
> Model Context Protocol is the tool-call substrate Anthropic shipped
> in late 2024 that every major AI vendor now speaks. The CVEs filed
> against MCP servers keep repeating a few shapes: auth middleware on
> one route but not on another route to the same handler, empty IP
> allowlists that let everyone in, path traversal in resource handlers,
> SSRF in fetch tools, tokens in query params.
>
> We built agent-audit-kit, an OSS scanner that runs offline and gives
> the same findings every run: SARIF + OWASP MCP Top 10 + compliance
> report for EU AI Act / SOC 2 / ISO 27001 / HIPAA / NIST AI RMF. No
> auth, no cloud. Apache-2.0.
>
> We also publish the MCP Security Index, a weekly leaderboard of public
> MCP servers (141 in the 2026-12-15 snapshot) with a grade card for
> each. Rule-level findings reach a card only 90 days after we notify
> the maintainer, or once they ship a fix.
>
> Links:
> - Scanner: https://github.com/sattyamjjain/agent-audit-kit
> - Leaderboard: https://sattyamjjain.github.io/agent-audit-kit/
> - Disclosure policy: https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/disclosure-policy.md
> - CVE-response ledger: https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.cves.md

**Expected questions & answers**

- "What makes this better than Snyk MCP-scan / `snyk/agent-scan`?"
  → No account required, air-gap friendly, compliance-evidence output,
  public CVE-response ledger, Sigstore-signed rule bundles.
- "How do you pick the servers?"
  → A GitHub code search for `mcpServers` in five common MCP config file
  names (`.mcp.json`, `mcp.json`, `claude_desktop_config.json` and two
  more), capped at 150 a week. 141 made the 2026-12-15 snapshot.

## r/ClaudeAI

**Title:**
> We built a security scanner specifically for Claude Code + MCP configs. Free, no account.

**Body:** shorter; lead with "scan your agent setup in 30 seconds":
> `pip install agent-audit-kit && agent-audit-kit scan .`
> Finds misconfigured hooks (CVE-2025-59536 was the catalyst), MCP
> servers without auth, skill poisoning in SKILL.md files, supply-chain
> risks in marketplace manifests, missing OAuth 2.1 PKCE.
> Outputs SARIF for GitHub Security tab.
>
> Repo: https://github.com/sattyamjjain/agent-audit-kit
> Index: https://sattyamjjain.github.io/agent-audit-kit/

## r/LocalLLaMA

**Title:**
> Deterministic security scanner for local MCP setups — no cloud, no LLM calls

**Body:** lean into the "no data leaves my machine" angle. Emphasize:
- zero network requests by default
- rules are patterns, parsers and version pins, no LLM inference
- grades your local config 0–100
- optional `--llm-scan` for semantic checks, opt-in only
- pip install / Docker / VS Code extension / pre-commit hook

## r/mcp

**Title:**
> Open-source scanner with rules for all 10 OWASP MCP Top 10 risks, SARIF, EU AI Act evidence

**Body:** developer-audience, technical:
> If you maintain an MCP server, this is the linter. Rules mapped to the
> OWASP MCP Top 10 and OWASP Agentic 2026 (ASI01 to ASI10), some risks
> much more thinly than others. A GitHub Action that writes SARIF for
> the Security tab. Docker image at ghcr.io. VS Code extension that
> flags issues as you type.
> Pre-commit hook: `agent-audit-kit install-precommit`.
