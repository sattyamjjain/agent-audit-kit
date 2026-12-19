# ottosulin/awesome-ai-security

Target: [ottosulin/awesome-ai-security](https://github.com/ottosulin/awesome-ai-security),
section "MCP Security" of its `README.md`. The release this waited for, 0.7.0,
has been out since 2026-12-07, so submit any time (step 5 of
[`launch/repo-controls.md`](../repo-controls.md)).

## Contribution rule, read on 2026-12-06 (commit 74c756168a98)

The repository has no CONTRIBUTING file. `README.md` line 5 asks for a pull
request, or a message to the maintainer. The "MCP Security" section writes
each entry as `* [Name](url) - _description_`, and recent entries sit at the
end of the section, so the line goes last.

## Entry line

```paste
* [AgentAuditKit](https://github.com/sattyamjjain/agent-audit-kit) - _Static scanner for MCP client configs, agent hooks and instruction files, skills and A2A agent cards. Runs offline by default and writes SARIF with OWASP MCP Top 10 and Agentic Top 10 ids. Apache-2.0._
```

## Pull request

Title:

```paste
Add AgentAuditKit to MCP Security
```

Body:

```paste
Adding AgentAuditKit to the MCP Security section.

It's an open source static scanner for MCP client configs, Claude Code hooks, agent instruction files, skills and A2A agent cards. It runs offline by default and needs no account. Findings come out as SARIF for GitHub code scanning, with OWASP MCP Top 10 and Agentic Top 10 ids. Apache-2.0.

Disclosure: I'm the author.
```
