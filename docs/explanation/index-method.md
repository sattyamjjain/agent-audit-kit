# How the MCP Security Index grades

The [MCP Security Index](https://sattyamjjain.github.io/agent-audit-kit/) is a
weekly table of letter grades for MCP client configuration files committed to
public GitHub repositories. This page says where those files come from, how a
grade is computed, what a grade does and does not mean, and how to dispute one.

The code is `benchmarks/crawler.py`, `benchmarks/index_builder.py` and
`.github/workflows/mcp-security-index.yml`. The numbers on this page are read
from them, and `tests/test_index_method_page.py` fails if one changes and this
page does not.

## Where the files come from

The workflow is scheduled for every Monday at 07:11 UTC and can also be started
by hand. Each run searches GitHub code for `mcpServers` in files with these
names, one query per name, in this order:

- `.mcp.json`
- `mcp.json`
- `claude_desktop_config.json`
- `cline_mcp_settings.json`
- `mcp_settings.json`

It skips a file it has already collected (the same repository and path), keeps
only files that parse as JSON, and stops at 150 files or after 1500 seconds
(`--limit 150 --max-seconds 1500`). If GitHub's rate limit stops the crawl
early, the files collected so far are graded; a crawl that collects none
publishes nothing.

Three things follow:

- The search also returns files whose names begin with one of those names, such
  as `.mcp.json.template`, `.mcp.json.example` or `.mcp.json.bak`. They are
  graded like any other file, so a grade can be for a template, an example or a
  backup rather than a configuration anyone runs.
- Which files make the 150 depends on the order GitHub's search returns them
  in that week. A repository can be in one snapshot and not the next. The Index
  is a sample of what the search returned, not a census of MCP servers.
- One repository can have several rows, one per file.

## What is scanned

Each file is scanned alone. The crawl copies it into an empty directory as
`.mcp.json` and runs `agent-audit-kit scan <directory> --format json` with the
scanner on `main` at the time of the crawl, with default options. So:

- Only that file is read. The server's code, the rest of the repository and the
  running server are not.
- Findings of [advisory-tier rules](../cli.md#advisory-findings) cost nothing,
  because the scan runs without `--include-advisory`.
- A scan that fails, or prints nothing within 30 seconds, leaves the file out
  of that week's Index.

To see what the Index counts for a file of your own, score a directory that
holds only that file, named `.mcp.json`:

```bash
mkdir ../index-check && cp .mcp.json ../index-check/ && aak score ../index-check
```

Compare the number, not the letter: `aak score` uses the other letter scale
below. It also runs the release you have installed, and the Index runs `main`,
so a rule change not yet released can make the two differ.

## The score

Start at 100 and subtract, for each finding:

| Severity | Points |
|---|---:|
| CRITICAL | 20 |
| HIGH | 10 |
| MEDIUM | 5 |
| LOW | 2 |
| INFO | 0 |

The score never goes below 0. This is the same sum as `aak score`
([How the score works](scoring.md)).

## Two letter scales

| Grade | Index | `aak score` and the badge |
|---|---|---|
| A | 90 and above | 90 and above |
| B | 80 to 89 | 75 to 89 |
| C | 70 to 79 | 60 to 74 |
| D | 60 to 69 | 40 to 59 |
| F | below 60 | below 40 |

The Index's letters come from `score_to_grade` in `benchmarks/index_builder.py`,
and `aak score`'s from `compute_score` in `agent_audit_kit/scoring/__init__.py`.
A file that scores 78 is a C on the Index and a B on its own badge.

Both scales stay on purpose. On 10 Dec 2026 the project's owner chose to keep
both, because changing either would move grades already published, on the Index
and in the README's demo, with no change in the findings
([the decision](https://github.com/sattyamjjain/agent-audit-kit/blob/main/kb/decisions/2026-12-10-keep-both-grade-scales.md)).

## What a grade means

A grade says what one committed file says, read alone by agent-audit-kit's
rules on the day of the crawl. Quote it that way: "the `.mcp.json` in this
repository, scanned on that date, had two CRITICAL findings".

A grade does not say:

- that the server can be exploited, or that anyone has exploited it;
- anything about the server's code, which is not read;
- that the file is in use: it may be a template, an example or a backup;
- that a credential the file appears to hold is live;
- that a file graded A is safe: the rules see only what is written in the
  file, and [What AAK does not do](../coverage/out-of-scope.md) lists what that
  leaves out.

The sum counts findings and does not weigh them by what they put at risk. One
CRITICAL finding leaves 80, a B on the Index, and ten LOW findings cost as much
as one CRITICAL.

## What is public, and when

- The grade, the score, and the Critical, High, Medium and Low totals: from
  the file's first snapshot.
- The server's name and a link to its repository: from the first snapshot for
  a grade of A, B or C. A server graded D or F is shown as "Server #n (unnamed
  until notified)", with no repository link and no name in its page's URL,
  until `benchmarks/disclosure_ledger.json` records a private notice to its
  maintainer. Its name and link appear at the first weekly snapshot after
  that. n counts the unnamed rows in table order, from 1, at every snapshot.
- Rule IDs and per-rule counts: 90 days after the maintainer was privately
  notified, as recorded in `benchmarks/disclosure_ledger.json`, or sooner if the
  ledger records a fix. A server with no recorded notice stays withheld however
  long it has been in the Index.
- File and line locations: never.

The [disclosure policy](../disclosure-policy.md) has the timeline and the notice
process.

## Disputing a grade

Anyone can dispute a grade through the private advisory form of the
agent-audit-kit repository, so the dispute names no server in public. A re-scan
of the file decides it. A wrong finding is a bug in agent-audit-kit: the rule is
fixed in public, with no server named, and the grade moves in the first weekly
snapshot that includes the file after the fix. Replies are best-effort, with no
fixed clock. [Disputing a grade](../disclosure-policy.md#disputing-a-grade) in
the disclosure policy has the steps.

## Grades are never paid for

No payment, sponsorship or support arrangement changes a grade, and no one can
pay to have a grade changed or removed. No one edits a grade by hand: a grade
changes only when a re-scan of the file gives a different result.

## Corrections

Every grade a dispute shows was wrong gets a row here: the date of the snapshot
that carried the correction, what was wrong, the fix, and how many grades moved.
A row names no server. When the fix is in agent-audit-kit, the row links its
pull request; like every rule fix, that pull request names the rule and no
server.

None yet. This log began on 19 Dec 2026.
