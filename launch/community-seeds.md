# Discussions seeds and good first issues

Text for steps 3 and 4 of [`launch/repo-controls.md`](repo-controls.md). The
release these waited for is 0.7.0, out since 2026-12-07, so post them any time,
from the owner's account.

The fixes the Announcements seed names are in 0.7.0's CHANGELOG section, and
the roadmap link opened on 2026-12-19. Check both again before posting.

## Discussions: Announcements (pin it)

Title:

```paste
The roadmap, and what's still open
```

Body:

```paste
AgentAuditKit has a public roadmap: https://sattyamjjain.github.io/agent-audit-kit/docs/roadmap/

It's the plan 0.7.0 was built against: read every file the main coding assistants run or load, and run inside those assistants as well as in CI. Each phase lists checks anyone can run, and the "Still open" section names what waits on hand verdicts, an account or a live run.

0.7.0 also fixed the first batch of things that looked shipped but weren't. The pre-commit hook selected no files, the GitLab template installed 0.3.0, a fresh install warned that its own feeds were stale, and a folder with no agent config got a clean result.

If AAK misses a file your agent reads, or a rule fires where it shouldn't, please post it in Q&A so we can fix those first.
```

## Discussions: Q&A

Title:

```paste
Is this a false positive? Post the finding here
```

Body:

```paste
If a finding looks wrong, post it here with the rule id, the file type and the smallest snippet that reproduces it. Please strip any secrets first.

Every rule has a page with what it detects and its known limitations: https://sattyamjjain.github.io/agent-audit-kit/docs/rules/ (SARIF output links each finding to its page). If a known limitation already covers your case, we'll point you to it. If not, it becomes an issue and a test fixture.
```

## Good first issues

No open issue outside the `cve-response` queue existed on 2026-12-06, so there
was nothing to label. File these four with the `good first issue` label (it
exists). Each adds an example for one of the four categories no example under
`examples/vulnerable-configs/` covers today.

Issue 1 title:

```paste
examples: add a vulnerable instruction-file example (agent-config category)
```

Issue 1 body:

```paste
No example under examples/vulnerable-configs covers the agent-config category yet.

Add examples/vulnerable-configs/14-agent-instructions/ with an AGENTS.md or CLAUDE.md that AAK-AGENT-001, -002 or -006 reports, and an expected-findings.json listing the rule ids, in the same shape as the other examples. Scan the folder with agent-audit-kit scan to check the ids match, then add a row to examples/README.md and update the count sentence at its top (tests/test_examples_readme.py says what it should read).

The rule pages at https://sattyamjjain.github.io/agent-audit-kit/docs/rules/ show what each rule looks for. Happy to help in the comments.
```

Issue 2 title:

```paste
examples: add a vulnerable SKILL.md example (agentic-skill category)
```

Issue 2 body:

```paste
No example under examples/vulnerable-configs covers the agentic-skill category yet.

Add examples/vulnerable-configs/15-unsafe-skill/ with a skills/<name>/SKILL.md that one of the agentic-skill rules reports, and an expected-findings.json with the rule ids. Scan the folder to confirm, then add a row to examples/README.md and update the count sentence at its top.

The rule pages at https://sattyamjjain.github.io/agent-audit-kit/docs/rules/ list each rule's category. Ask here if one is unclear.
```

Issue 3 title:

```paste
examples: add a composition example (two safe-looking servers that chain)
```

Issue 3 body:

```paste
No example under examples/vulnerable-configs covers the composition category yet.

Add examples/vulnerable-configs/16-tool-chain/ with an .mcp.json whose servers together form a chain one of the AAK-COMPOSE rules reports, and an expected-findings.json with the rule ids. AAK drops a chain when one of its servers already has a finding at the chain's severity or higher, so keep each server clean on its own.

Scan the folder to confirm, then add a row to examples/README.md and update the count sentence at its top.
```

Issue 4 title:

```paste
examples: add an MCP server-card example (mcp-server-card category)
```

Issue 4 body:

```paste
No example under examples/vulnerable-configs covers the mcp-server-card category yet.

Add examples/vulnerable-configs/17-server-card/ with a server card that one of the AAK-MCP-CARD rules reports, and an expected-findings.json with the rule ids. Each rule's page at https://sattyamjjain.github.io/agent-audit-kit/docs/rules/ says which file name and path it reads.

Scan the folder to confirm, then add a row to examples/README.md and update the count sentence at its top.
```
