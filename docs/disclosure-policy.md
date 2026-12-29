# Coordinated disclosure policy

agent-audit-kit publishes the **MCP Security Index**, an automated
leaderboard grading public MCP server configs. Before a finding is ever visible
on that leaderboard, we follow this policy.

## Reporting to maintainers

When our weekly crawl discovers a previously-unseen finding, we:

1. Read the affected project's `SECURITY.md` and threat model, if it has
   them. Use the channel they name, and follow their rules on reports
   written with AI help.
2. Check the finding again on the file as it is on the default branch,
   and note the commit SHA. A person reads the file and confirms the
   finding before anything is sent, and a person sends the notice: no
   bot or AI session sends one.
3. Open a **private** security advisory (or private issue) on the
   affected repository as soon as we reasonably can after the scan that
   discovered it — best-effort, prioritised by severity, with no fixed
   clock (this is a solo-maintained project).
4. Write the notice this way:
   - Open with a paragraph of at most six sentences: what the file sets
     up, what someone could do with it, and the fix.
   - State the deployment and the threat assumed: the file used as
     committed, and who the attacker is.
   - Include the rule ID (e.g. `AAK-MCP-011`), the file + line pointer,
     the commit SHA it was checked on, the remediation text the scanner
     carries, the CVSS-estimated severity, and a link to this policy.
   - Say what could not be built, run or reproduced. A finding is read
     from a committed file; agent-audit-kit never runs the server, so a
     notice claims no exploit that nobody ran.
   - Name any AI help in an `Assisted-by:` line (the tool and the model),
     when one found the finding or wrote any of the notice.
5. If no private-issue channel is available, we email the addresses
   listed in `SECURITY.md` / `security@<domain>` / the last-committing
   author address — in that order.
6. Record the notice in
   [`benchmarks/disclosure_ledger.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/disclosure_ledger.json):
   the date and the channel, nothing else. That file is public, so it
   never holds rule IDs, email addresses or advisory links. The index
   reads its 90-day clock from this record and from nothing else.

## Disclosure timeline

- **Day 0:** the private notice is sent and recorded in the ledger. A
  server whose maintainer has not been notified has no Day 0: its
  rule-level detail stays withheld however long it has been in the
  index.
- **Day 30:** reminder if no response or fix yet.
- **Day 60:** second reminder.
- **Day 90:** the server's rule IDs and per-rule counts are added to
  its public card on the MCP Security Index, with the first weekly
  snapshot on or after day 90 that includes the server. File and line
  locations are not published. The maintainer is notified again
  24 hours before publication.
- **Maintainer fix earlier:** if the maintainer ships a fix before
  day 90, we record the date as `fixed_at` and the detail is published
  with the next weekly snapshot after it, with a thank-you credit.

Reminders, the 24-hour heads-up and the credit are sent by hand. The
index automates only the dates: it withholds detail until the ledger
says the 90 days have passed or a fix has landed.

## What we publish during embargo

Until then, a server's grade can still shift (e.g. from **B** to
**C**), but its public card and its row in `data/index.json` show only
the aggregate severity counts, not the rule IDs. Any research-grade
detail is held until embargo expiry.

A server graded D or F is also shown without its name. Its card and its
row in `data/index.json` read "Server #n (unnamed until notified)", with no
link to its repository and no name in the card's URL, until the ledger
records a notice to its maintainer. The name and link appear with the first
weekly snapshot after the notice is recorded. A server graded A, B or C is
named from its first snapshot.

## Entries we leave out

A maintainer can ask us to take a repository off the index, for any reason
and at no cost, through the private channel under [Where](#where). We may
also leave one out while we prepare a private notice. `benchmarks/index_omitted.json`
lists each one as a SHA-256 digest, not a name, and every build reads it. An
omitted repository has no row, no card and no place in the totals.

## Disputing a grade

A grade on the MCP Security Index says what one committed file says, read
alone by agent-audit-kit's rules. It never says the server can be
exploited. [How the MCP Security Index grades](explanation/index-method.md)
explains the crawl, the score and both letter scales.

### Who can dispute

The maintainer of the graded repository can, and so can anyone who thinks
a finding on it is wrong. A finding that should not fire is a bug in
agent-audit-kit, whoever reports it.

### Where

Open a private advisory at
<https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new>,
the same form as a security report, so the dispute itself names no server
in public. A public issue works too if you prefer; while the server's detail
is withheld, our replies there name no rule ID.

### What to include

- the server's name as the Index shows it, and the snapshot date;
- the file the grade is for: the repository and the path;
- what you think is wrong: a finding that should not fire, a file that has
  changed since, or a score that does not add up;
- if the file changed, the commit that changed it.

### What happens

1. We re-scan the file as it is now on its default branch, the way the
   crawl does: alone, copied into an empty directory as `.mcp.json`.
2. If a finding is wrong, we fix the rule in a public pull request that
   names no server, with a test that shows the fix. The grade moves in the
   first weekly snapshot that includes the file after the fix is merged.
3. If the file has changed, nothing needs fixing: the grade moves in the
   first weekly snapshot that includes the new file.
4. If a finding stands, we say why and give the rule's remediation text.
   The grade stays until the file changes.
5. If the maintainer has not yet had the private notice described under
   [Reporting to maintainers](#reporting-to-maintainers), our reply carries
   what the notice would, and the ledger records it as the notice, which
   starts the 90-day clock.

We answer as soon as we reasonably can: best-effort, prioritised by
severity, with no fixed clock (this is a solo-maintained project). The
weekly crawl does not grade every file every week, so a corrected grade
appears only in a snapshot that includes the file.

### What does not change a grade

Only a re-scan changes a grade. No one edits a grade by hand. A grade is
never paid for: no payment, sponsorship or support arrangement changes one,
and no one can pay to have a grade changed or removed. Taking an entry off
the index is free, and is not a grade ([Entries we leave out](#entries-we-leave-out)).

### Where corrections are logged

Every grade a dispute shows was wrong gets a dated row in the
[corrections log](explanation/index-method.md#corrections). A row names no
server. When the fix is in agent-audit-kit, the row links its pull request;
like every rule fix, that pull request and its CHANGELOG line name the rule
and no server.

## What we do *not* do

- We do not publish proof-of-concept exploits.
- We do not publish findings against projects under active coordinated
  disclosure with another party (we honor the earliest embargo).
- We do not accept bug bounties.

## Contact

Security reports about agent-audit-kit itself: open a private advisory
at <https://github.com/sattyamjjain/agent-audit-kit/security/advisories>.
This is the only supported channel. It creates a timestamped, triaged
record, and the 90-day clock for a report about agent-audit-kit runs
from that record.

## Scope

This policy applies only to detections produced by agent-audit-kit's
automated scanners and to the MCP Security Index published from those
scans. Hand-authored research we happen to come across is reported via
the affected project's own policy and has its own timeline.

## Changes

| Date | Change |
|---|---|
| 2026-04-18 | Initial version (v0.3.0 launch). 90-day embargo. |
| 2026-10-10 | The clock starts at the recorded private notice (`benchmarks/disclosure_ledger.json`), not at first scan. Until 2026-10-10 the index restarted it every weekly run, so nothing ever reached day 90, and `data/index.json` carried the rule IDs of withheld servers. Servers not yet notified now stay withheld, `data/index.json` carries no rule IDs while a server is withheld, and the doc says which steps are manual. |
| 2026-12-19 | Added "Disputing a grade": who can dispute, the private channel, what to include, what happens, that only a re-scan changes a grade and none is ever paid for, and where corrections are logged. The method is on the new page [How the MCP Security Index grades](explanation/index-method.md). Nothing the index publishes changed. |
| 2026-12-20 | A notice now follows the affected project's `SECURITY.md` and threat model, names the commit it was checked on, is confirmed and sent by a person, opens with a short paragraph, says what could not be reproduced, and names any AI help in an `Assisted-by:` line. Nothing the index publishes changed. |
| 2026-12-25 | A server graded D or F is shown unnamed, as "Server #n (unnamed until notified)" with no link to its repository, until the ledger records a notice to its maintainer. Its grade, score and severity totals are still published. |
| 2026-12-28 | Added "Entries we leave out": a maintainer can have a repository taken off the index, and we can hold one back while a private notice is prepared. |
