# Suppress findings and adopt a baseline

AAK has three ways to accept a finding without turning its rule off:

| Mechanism | Where it lives | Use it for |
|---|---|---|
| A baseline | A file `aak scan --create-baseline` writes, committed to the repository | Adopting AAK on an existing repository: accept everything there today, gate on what is new |
| A waiver | `waivers` in `.agent-audit-kit.yml`, with an owner, a reason and an end date | Accepting one deliberate finding (or one rule in one place) that someone owns |
| An `aak-ignore` comment | On or above the flagged line | Accepting a finding in your own code or config, next to the code |

`exclude-rules` and `ignore-paths` still exist and still turn a rule or a path off
for the whole project. A suppression accepts specific findings and leaves the
rule on everywhere else.

A suppressed finding is not counted, scored or gated. It stays visible:
the console counts it, `--show-suppressed` lists it, the JSON report lists it
under `suppressedFindings`, and SARIF keeps it as a result with a
`suppressions` entry.

## Adopt AAK on an existing repository

From 0.7.0, `aak scan` fails on an open CRITICAL finding by default. On a
repository that has findings today, record them in a baseline first, so the
build fails only on findings that are new:

```bash
aak scan . --create-baseline .aak-baseline.json
git add .aak-baseline.json
```

`--create-baseline` writes every open finding, at every severity, to the file
and exits 0 whatever `--fail-on` says. Then gate on new findings only, either
with the flag:

```bash
aak scan . --baseline .aak-baseline.json --fail-on high
```

or with the config, so every run uses it:

```yaml
# .agent-audit-kit.yml
baseline: .aak-baseline.json
fail-on: high
```

The config's path is read relative to the scanned directory. In the GitHub
Action, set the `baseline` input (or the config key):

```yaml
- uses: sattyamjjain/agent-audit-kit@v0.7.16
  with:
    baseline: .aak-baseline.json
    fail-on: high
```

How findings are matched:

- A finding is matched on its rule, its path and its fingerprint: the hash of
  the flagged line's text and the rule id, the value SARIF writes as
  `primaryLocationLineHash` and the JSON report as `fingerprint`. The line
  number is not part of it, so code added above a finding does not reopen it.
- Editing the flagged line changes its fingerprint, so the finding comes back
  as new. That is deliberate: the accepted line is no longer the line in the file.
- Entries are counted. Two identical flagged lines in one file share a key, and
  a baseline that accepted one of them reports the second as new.
- When entries no longer match anything (the code was fixed or removed), the
  scan prints a note; re-run `--create-baseline` to prune them, and `-v` lists
  them.
- Give each entry a `reason`, by hand, when you review it: why the finding was
  accepted. The reports give it as the suppression's justification, in place of
  "accepted in the baseline FILE". Findings the baseline accepted from entries
  without one draw a single note on every scan, never a failure. Re-creating
  the baseline over the same file keeps the reason of every entry still found.

```json
{"ruleId": "AAK-MCP-001", "path": "01-no-auth-remote/.mcp.json", "fingerprint": "...", "count": 1, "severity": "critical", "line": 4, "title": "...", "reason": "internal network only; SEC-142"}
```
- `--baseline` also takes a SARIF report from an earlier `aak scan --format
  sarif` run, as long as it was not written with `--fingerprint-strategy
  disabled`.
- A missing or unreadable baseline is an error (exit 2), never a silent full
  report.

The baseline file is sorted, has one entry per line and no timestamp, so
re-creating it for an unchanged project writes the same bytes and a review
shows one line per accepted finding. Its format is `baseline-v1`
(`schema/baseline-v1.schema.json`). `--create-baseline` cannot be combined with
`--diff` or `--baseline`: a baseline describes the whole project. A scan that did
not finish (a scanner crashed or refused a file) still writes the file and still
exits 1.

`aak diff --baseline OLD.sarif --current NEW.sarif` is a different tool: it
compares two SARIF files and keys on the line number as well, so a finding
whose line moved shows as resolved and reintroduced.

## Accept a finding with a waiver

```yaml
# .agent-audit-kit.yml
waivers:
  - rule: AAK-MCP-009
    path: .mcp.json
    fingerprint: "3f2a9c41d07e"
    reason: Internal gateway, approved in SEC-1234
    owner: platform-security@example.com
    expires: 2027-03-31
    ticket: SEC-1234
```

| Key | Required | Meaning |
|---|---|---|
| `rule` | yes | A rule id this release knows |
| `reason` | yes | Why the finding is accepted |
| `owner` | yes | Who answers for it |
| `expires` | yes | `YYYY-MM-DD`; the waiver holds through that day (UTC) |
| `path` | no | A file (`.mcp.json`), a directory ending in `/` (`servers/`), or a glob (`servers/*/mcp.json`; `*` also matches `/`). Relative to the scanned directory |
| `fingerprint` | no | 12 to 64 hex characters, a prefix of the finding's fingerprint. Quote it, or YAML may read an all-digit value as a number |
| `ticket` | no | A tracking reference |

A waiver with only `rule` accepts that rule everywhere, with an owner and a
date. Add `path` to narrow it to a file or directory, and `fingerprint` to
narrow it to one flagged line. `aak scan -v` prints the first 16 characters of
each finding's fingerprint, and the JSON report has the whole value.

`expires` is required, because a waiver without an end date is a permanent
ignore nobody revisits. After that day the waiver stops suppressing: its
findings are reported and gated again, each carrying the expired waiver as a
rejected suppression, and the scan prints a warning naming the waiver and its
owner. An active waiver for the same finding wins over an expired one, so a
renewal can be added beside the old entry. The scan also prints a note for a
waiver ending within 14 days, one ending more than 365 days out, and one that
matched nothing (not raised when `--rules`, `--exclude-rules`, `--diff` or a
preset narrowed the run, since the rule may not have run).

A malformed waiver (a missing or unknown key, a date that is not
`YYYY-MM-DD`, an unknown or retired rule id) is an error that names the entry,
such as `.agent-audit-kit.yml waivers[2]`, and the scan exits 2. A waiver
cannot name `AAK-INTERNAL-SCANNER-FAIL` or `AAK-LLM-002`: those record a scan
that did not finish, and nothing suppresses them.

Keep waivers and the baseline under review: list `.agent-audit-kit.yml` and the
baseline file in `CODEOWNERS`, so accepting a finding needs a security
reviewer.

## Accept a finding with an `aak-ignore` comment

```python
url = os.environ.get("MCP_URL", "http://10.0.0.5:3000/mcp")  # aak-ignore: AAK-MCP-009 lab box, owned by the platform team
```

```yaml
# aak-ignore: AAK-TRANSPORT-001,AAK-MCP-009 internal sidecar on the pod network
mcp_url: http://10.0.0.5:3000/mcp
```

The comment is `aak-ignore:`, one or more rule ids separated by commas, a space
and the reason. It must name each rule (there is no blanket form) and give a
reason; one without a reason suppresses nothing and the scan prints a warning
on that line. It counts when it is a comment on the flagged line, or a
whole-line comment in the block of up to 5 consecutive comment lines directly
above it; a blank line ends the block.

Comments are read in these files:

| Comment | Files |
|---|---|
| `#` | `.py`, `.pyi`, `.yaml`, `.yml`, `.toml`, `.sh`, `.bash`, `.zsh`, `.rb`, `.r`, `.tf`, `.tfvars`, `.hcl`, `.ini`, `.cfg`, `.conf`, `.properties`, `.dockerfile`; `Dockerfile*`, `Containerfile*`, `.env*`, `requirements*.txt`, `constraints*.txt`, `Pipfile`, `Gemfile`, `Makefile`, `Caddyfile`, `sshd_config`, `ssh_config` |
| `//` or `/* */` | `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.tsx`, `.jsx`, `.go`, `.rs`, `.java`, `.kt`, `.kts`, `.scala`, `.cs`, `.swift`, `.c`, `.h`, `.cc`, `.cpp`, `.hpp`, `.gradle`, `.jsonc`, `.json5` |
| `--` | `.sql`, `.lua` |
| none: use a waiver | `.json`, Markdown (`.md`, `.mdc`, `.markdown`), lock files, other `.txt`, `.html`, `.xml`, any other file |

JSON is in the last row because strict JSON has no comments: Claude Code and
other clients reject a comment in `.mcp.json`. Markdown is there because in a
`SKILL.md`, `CLAUDE.md` or `AGENTS.md` the text is what the agent reads, so a
comment there would sit inside the very text it excuses. A comment in one of
those files prints a warning saying it is not read.

### Rules that accept only a waiver

Some rules judge text an agent reads, such as a tool description, a skill or an
instruction file, or a release a malware feed lists. That text can carry its
own comment: a poisoned tool description in a YAML block scalar or a FastMCP
docstring could include an `aak-ignore` line for the rule that judges it. So an
`aak-ignore` comment never suppresses these rules, and the scan prints a
warning when one names them. A waiver in `.agent-audit-kit.yml`, which the
repository owner writes, or the baseline still can.

They are the instruction-file rules (`AAK-AGENT-001` to `AAK-AGENT-006`,
`AAK-CLAUDE-WIN-001`, `AAK-AGENT-TRUST-004`, `AAK-AGENT-TRUST-012`), the tool
poisoning and rug-pull rules (`AAK-POISON-*`, `AAK-RUGPULL-*`,
`AAK-IPI-WILD-CORPUS-001`, `AAK-MCP-FHI-001`, `AAK-PRTITLE-IPI-001`,
`AAK-DEEPSEEK-V4-MOE-TOOL-INJ-001`), the skill rules (`AAK-SKILL-*`,
`AAK-AST02-001`, `AAK-AST04-001`, `AAK-AST10-001`,
`AAK-SKILL-INSTALL-MALICIOUS-001`, `AAK-SKILL-INSTALL-UNPINNED-002`), the
malware-feed rules (`AAK-MALICIOUS-RELEASE-001`, `AAK-MALICIOUS-RELEASE-002`,
`AAK-MALICIOUS-EXTENSION-001`), the customer-facing AI rules (`AAK-CUSTOMER-AI-001`,
`AAK-CUSTOMER-AI-002`) and `--llm-scan`'s `AAK-LLM-001`. Each rule's page
says whether a comment can suppress it.

## Which one wins

For each finding, in order:

1. `AAK-INTERNAL-SCANNER-FAIL` and `AAK-LLM-002` are never suppressed: a
   suppressed incomplete run would read as a clean one.
2. Waivers. An active waiver that matches suppresses the finding. A matching
   waiver that has expired, with no active one beside it, reopens the finding,
   and neither a comment nor the baseline can hide it again.
3. An `aak-ignore` comment.
4. The baseline.

So `--create-baseline` never writes a finding a waiver or a comment already
accepts.

## Scanning a repository you did not write

A repository's own comments, waivers and baseline are its author's claims.
`--no-suppressions` ignores all three and reports every finding:

```bash
aak scan ./vendored-server --no-suppressions
```

The same holds for a pull request against your own repository: it can add a
waiver, a baseline entry or a comment that accepts the finding it introduces.
In the GitHub Action, `no-suppressions: true` passes the flag. The input was
added in v0.7.14: `@v0.7.13` and earlier ignore it with an "Unexpected input"
warning and keep the repository's suppressions. Pair it with an `org-policy`
floor, which holds the config's other keys (`rules`, `exclude-rules`,
`ignore-paths`, `severity`, `fail-on`):

```yaml
- uses: sattyamjjain/agent-audit-kit@v0.7.16
  with:
    no-suppressions: true
```

`inline-suppressions: false` in your own `.agent-audit-kit.yml` turns comments
off for your repository while keeping waivers and the baseline.

## In the reports

- Console: the Summary band shows `Suppressed: 12 (inline 3, waiver 2, baseline 7)`;
  `--show-suppressed` lists each one with what suppressed it. Notices (a
  malformed comment, an expired waiver) are printed after the feed lines, and
  on stderr for `--format json` or `sarif`, `-o` and `-q`.
- JSON: `findings` holds open findings only; `suppressedFindings` lists the
  suppressed ones with their `suppression`, `summary.suppressed` and
  `summary.suppressedBy` count them, and `notices` lists the notices
  ([JSON report](../reference/json-report.md#suppressions)).
- SARIF: suppressed findings are results with a `suppressions` entry, and with
  a baseline every result has a `baselineState`
  ([SARIF output](../reference/sarif.md#suppressions)). `--sarif-suppressed omit`
  (or `sarif-suppressed: omit` in the config) leaves them out.
- PR summary: one line with the suppressed count and how many waivers expired.

GitHub code scanning ignores the SARIF `suppressions` property, so an uploaded
suppressed result opens an alert like any other. The GitHub Action therefore
leaves suppressed results out by default (its `sarif-suppressed` input is
`omit`), and the CLI prints a line on stderr when it writes them inside GitHub
Actions. To close alerts that are already open, dismiss them in the Security tab
or with `advanced-security/dismiss-alerts`. Other SARIF readers, such as the VS
Code SARIF viewer and DefectDojo, read the property, which is why the CLI keeps
suppressed results by default.

`aak score`, `aak notify` and the editor diagnostics apply the same comments,
waivers and baseline as `aak scan`. `aak report`, `aak vex` and `aak fix` do not:
an auditor's report and a fix list everything.

## Limitations

- An `aak-ignore` comment is recognised by its comment marker; AAK does not
  parse string literals, so the same text inside a quoted value on the flagged
  line also counts.
- An `aak-ignore` comment that suppresses nothing is not reported: only the
  lines next to findings are read.
- Only the first 4,096 characters of a line are searched for a comment, and a
  file larger than 2,000,000 bytes is not read for one; a finding there takes a
  waiver.
- A finding with no line number, or in a file outside the scanned directory
  (such as one `--include-user-config` reads), can only be waived in
  `.agent-audit-kit.yml`.
- Rules that judge text an agent reads, and malware-feed rules, accept only a
  waiver or the baseline.
- A JSDoc-style continuation line (` * aak-ignore: ...`) inside a `/* */` block
  is not a comment line here; put the comment on a line that starts with `//`
  or `/*`.
- GitHub code scanning ignores SARIF `suppressions`.
