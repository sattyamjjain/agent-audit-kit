# Puliczek/awesome-mcp-security

Target: [Puliczek/awesome-mcp-security](https://github.com/Puliczek/awesome-mcp-security),
`README.md`, section "Articles, X threads and Blog Posts", subsection "2026".
This entry is the State of MCP Security report, not the scanner. The release
this waited for, 0.7.0, has been out since 2026-12-07, so submit any time (step 5
of [`launch/repo-controls.md`](../repo-controls.md)). The list has no
agent-audit-kit entry: the earlier pull request for the scanner,
https://github.com/Puliczek/awesome-mcp-security/pull/217, was closed without
merging on 2026-11-30.

## Contribution rule, read on 2026-12-06 (CONTRIBUTING.md at commit 6f576bed1a74)

- Line 7: a tool needs at least 50 stars, 3 months of age and commits in the
  last 6 months. AgentAuditKit had 12 stars on 2026-12-06, so the scanner's own
  entry waits until it passes 50 (it meets the other two).
- Line 8: papers, articles and research are reviewed on content, with no star
  bar. The report goes in under this line.
- Line 11: an author says so in the pull request.
- Line 20: the format is `- (DD.MM.YYYY) [NAME by Author](link) - short description`.
- Line 22: papers carry `(YYYY-MM)`; articles carry their publication date.
- Line 24: new entries go on top of their section.
- Line 28: one pull request per entry, with no change to other entries, the
  formatting or the line endings.

Section: "Papers" holds arXiv and Zenodo papers. The two other "State of MCP"
studies on the list (mcp.market, 19.09.2026, and Spellwarden, 10.11.2026) sit
under "Articles ... / 2026" with a day date, so the report goes there, dated by
its first publication on 17 August 2026 (`research/state-of-mcp-2026/REPORT.md`
line 3). Line 24 puts it on top of "2026", above entries dated later; the PR
body offers to move it.

Before submitting, check the two figures against the report markers in
`README.md` (`report:corpus`, `report:noauth-n`); these are report v1.10's.

## Entry line

```paste
- (17.08.2026) [The State of MCP Security, 2026 by Sattyam Jain](https://sattyamjjain.github.io/agent-audit-kit/docs/research/state-of-mcp-2026/REPORT/) - Offline scan of 2,303 public MCP server configs from a GitHub crawl and the official MCP Registry. 1,166 declare no credential or recognised auth header for a remote server. It publishes its method, corpus and per-rule results.
```

## Pull request

Title:

```paste
Add The State of MCP Security, 2026
```

Body:

```paste
Adding The State of MCP Security, 2026 under Articles (2026). It's an offline scan of 2,303 public MCP server configs from a GitHub crawl and the official MCP Registry. The report publishes its method, corpus sources and per-rule results. Its version changes when one of its numbers does, or when the wording of one is corrected, so you can cite a figure by version.

Disclosure: I wrote the report and the scanner it uses, AgentAuditKit. I'm submitting only the report, since the scanner is below the 50-star bar in CONTRIBUTING.md.

It was first published on 17 August 2026. I've put it on top of 2026 as CONTRIBUTING.md asks; let me know if you'd rather have it in date order.
```
