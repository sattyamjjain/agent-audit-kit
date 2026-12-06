# Output formats

`aak scan --format FORMAT` picks the main report, written to stdout or to `-o FILE`.
`--extra-report FORMAT=PATH` (repeatable) writes more reports from the same run, so
every file holds the same findings:

```bash
aak scan . --format sarif -o aak.sarif \
  --extra-report junit=aak-junit.xml \
  --extra-report gitlab-sast=gl-sast-report.json \
  --extra-report html=aak.html
```

`--extra-report` is command line only: a repository's `.agent-audit-kit.yml` can come
with the code being scanned, so an `extra-report` key there is ignored with a warning.
A bad `FORMAT=PATH`, or two reports naming one file, exits 2 before the scan. The
config's `format` key takes the same values as `--format`; one that names no format
exits 2 before the scan.

Every format below applies `--severity` the same way, and lists a record of a run that
did not finish (a scanner that stopped, a refused file) whatever the floor.

| Format | For | Reader |
|---|---|---|
| `console` | a person at a terminal | |
| `json`, `json-v1` | scripts, dashboards | [JSON report](json-report.md) |
| `sarif` | GitHub code scanning, DefectDojo, GitLab Ultimate | [SARIF output](sarif.md) |
| `compact` | an agent reading the result | `schema/compact-v1.schema.json` |
| `junit` | a CI system's test tab | Jenkins `junit`, GitLab `reports:junit`, Azure Pipelines, CircleCI |
| `gitlab-sast` | GitLab on any tier | `artifacts:reports:sast` |
| `csv` | triage in a spreadsheet, GRC tools | any CSV reader |
| `html` | a reviewer without a platform | a browser, offline |

## junit

One `<testsuites>` holding one `<testsuite name="agent-audit-kit">`, with the scan's
duration and start time, and `<properties>`: `aak.version`, `aak.fail_on`,
`aak.min_severity`, `aak.feed.<name>.ageDays` for each stale feed, and
`aak.advisory_hidden` when the run hid advisory findings.

- `scan completed` is always the first test case, because Jenkins fails a build on a
  report with no test cases. When the scan did not finish it carries
  `<error type="incomplete">` naming what stopped.
- With `--fail-on-stale-feed`, a `data feeds current` case carries
  `<error type="stale-feed">` when a feed is stale.
- Each reported finding is a test case: `classname` is the rule id, `name` its
  `path:line`, and `file` and `line` its location. It fails
  (`<failure type="SEVERITY">`, with the evidence, the fix and the rule page) exactly
  when the scan's gate fails on it: at or above `--fail-on` and from a rule that gates.
  Otherwise it passes with the same text in `<system-out>`; a rule held back from
  gating says so. `--fail-on none` fails no case.
- A suppressed finding is a `<skipped>` case saying what accepted it, for example
  `waived by alice until 2027-01-31: internal test server`.

The structure is the Jenkins xUnit plugin's `junit-10.xsd` plus the `file` and `line`
attributes, which GitLab and CircleCI read; the test suite validates against that XSD.
Text that XML cannot hold (a NUL, an escape character) shows as U+FFFD.

## gitlab-sast

A GitLab SAST report, schema 15.2.4, the newest version GitLab's own schema gem
accepts as is. File it under
`artifacts:reports:sast`; Free and Premium show the findings in the merge request and
the pipeline's security tab, where SARIF (`reports:sarif`) needs Ultimate.

- `scan.analyzer` and `scan.scanner` name AgentAuditKit and its version; `scan.status`
  is `failure` when the scan did not finish, and `scan.messages` lists what stopped,
  stale feeds and how many findings were suppressed.
- Each vulnerability's `id` is a UUID made from its path and its SARIF
  `primaryLocationLineHash`, so it stays the same across runs while the flagged line
  does. Its first identifier, the one GitLab treats as primary, is the AAK rule with a
  link to the rule's page; each CVE the rule names follows, linking NVD. `severity` is
  `Critical`, `High`, `Medium`, `Low` or `Info`; `solution` is the fix; `location`
  has `file` and, when known, `start_line`.
- Suppressed findings are left out: GitLab has its own dismissal, and a waived finding
  must not come back as new. A record of a run that did not finish is not a
  vulnerability; it is in `scan.messages`.
- No field schema 15 removed is written. Moving to a later schema is the
  `SCHEMA_VERSION` constant in `agent_audit_kit/output/gitlab_sast.py` and a newly
  vendored copy under `tests/fixtures/gitlab_sast/`.

GitLab ingests a security report only from a job that succeeds, so run the report job
with `--fail-on none` and gate in another job, as the [GitLab template](../gitlab-ci.md)
does.

## csv

A header and one row per finding, open findings first (worst first), then the
suppressed findings at or above the floor. The columns, which only ever grow at the
end:

`severity, rule_id, title, category, file_path, line, evidence, remediation, help_uri,
cve_references, owasp_mcp, owasp_agentic, owasp_ast, fingerprint, original_severity,
suppressed, suppression_reason, suppression_expires, atlas, owasp_llm, cosai_mcp,
nist_ai_600_1, maestro`

- Lists are joined with `;`.
- `fingerprint` is the SARIF result's `primaryLocationLineHash` and the JSON report's
  `fingerprint`, the value a waiver matches.
- `original_severity` is set only when a severity override changed the finding's.
- `suppressed` is `true` for an accepted suppression; an open finding whose waiver
  expired has `false` and says so in `suppression_reason`.
- A spreadsheet runs a cell that starts with `=`, `+`, `-` or `@`, and evidence is
  text from the scanned repository. Any cell starting with one of those (after leading
  spaces), a full-width form of one, a tab, a carriage return or a line feed gets a
  leading `'`. A value that really starts with `-`, such as `--api-key ***`, shows the
  quote too.
- The table stays rectangular, so the counts other reports print as notes (findings
  below the floor, advisory findings hidden) are not in it; the JSON report's
  `summary` carries them, and when CSV is the main report `aak scan` prints the
  advisory count on stderr.

## html

One file with everything in it: no script, no stylesheet, font or image from anywhere,
and a Content-Security-Policy that forbids every fetch and every script. Rule ids link
to their pages with plain links, which load nothing until followed. Every text from
the scan is escaped. The header names the scanned directory by its last part only.

The page has a summary table (counts by severity, files scanned, rules evaluated,
whether the scan finished, the build gate, suppressions), then notes (stale feeds,
advisory findings hidden, findings below the floor), a table of findings by rule, one
table per severity with each finding's evidence, fix, references and gate status
behind a "Show details" control, and the suppressed findings, collapsed. An unfinished
scan says so in the page title, in a section at the top of the page listing what did
not finish, and in the summary's Result row, which links to that section.

It is written to WCAG 2.2 AA: landmarks and a skip link, one `h1` and nested
headings, tables with captions and scoped headers, severity always written as text,
keyboard-reachable scroll regions for wide tables named by their headings, a visible
focus ring, light and dark colours that each meet 4.5:1 for text, and Windows
high-contrast support. Printing, or saving as PDF, uses the light colours and prints
every finding's details expanded, in any browser: each "Show details" has a copy of
its content that only print shows.

## In the GitHub Action

The Action's `format` input takes these values, but its counts and the `sarif-file`
output read the report as SARIF, so keep `format: sarif` and add the rest with the
`extra-reports` input, one `FORMAT=PATH` per line:

```yaml
- uses: sattyamjjain/agent-audit-kit@v0.6.39
  with:
    extra-reports: |
      junit=aak-junit.xml
      html=aak.html
```
