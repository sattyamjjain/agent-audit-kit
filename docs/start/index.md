# Choose your path

AgentAuditKit scans the files that configure AI agents (MCP servers, hooks, skills,
plugins, instruction files) and the code behind MCP tools, offline, and reports what
an attacker could use.

New to it? [Install](../install.md) it, then take the
[tutorial](../tutorials/first-scan.md): one broken config, scanned, fixed, pinned and
gated in about ten minutes. Or try the
[browser playground](https://sattyamjjain.github.io/agent-audit-kit/docs/playground/)
on one pasted file first.

## By role

| You are | Start with |
|---|---|
| A developer using an AI coding assistant | [For developers](../for/developers.md) |
| Someone who publishes an MCP server | [For MCP server authors](../for/mcp-server-authors.md) |
| A platform or DevSecOps team running it across repositories and machines | [For platform teams](../for/platform-teams.md) |
| A security reviewer or a compliance owner | [For security reviewers](../for/security-reviewers.md) |
| An auditor handed an evidence bundle | [For auditors](../for/auditors.md) |
| Deciding whether it may run in your environment | [For procurement](../for/procurement.md) |

## By assistant

[Claude Code](../quickstart/claude-code.md) ·
[OpenAI Codex](../quickstart/codex.md) ·
[Cursor](../quickstart/cursor.md) ·
[GitHub Copilot](../quickstart/copilot.md) ·
[Gemini CLI](../quickstart/gemini-cli.md) ·
[OpenCode](../quickstart/opencode.md) ·
[Kiro](../quickstart/kiro.md) ·
[CI](../quickstart/ci.md)

Each quickstart lists the files a scan reads for that client and how to put AAK
inside it. Coming from mcp-scan? [Migrate from mcp-scan](../how-to/migrate-from-mcp-scan.md).

## How these docs are organised

- Tutorials teach by doing one thing end to end.
- How-to guides each solve one task, such as adopting a baseline or running in
  air-gapped CI.
- Reference pages list every command, flag, key, output field and rule.
- Explanation pages say why it works the way it does: the architecture, the score,
  what has been measured.
