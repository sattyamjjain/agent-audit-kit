# Configuration file

`aak scan` reads `.agent-audit-kit.yml` from the scanned directory, or the file
`--config PATH` names. Every key is optional. A flag given on the command line
wins over the same key in the file; the file supplies the default. The file is
read as the scanners read a repository's YAML: a regular file of at most 1 MB,
nested no deeper than 100 levels. A file that is not a YAML mapping is treated
as no config.

```yaml
severity: low
fail-on: high
ignore-paths:
  - vendor/
exclude-rules:
  - AAK-SUPPLY-005
baseline: .aak-baseline.json
waivers:
  - rule: AAK-MCP-009
    path: .mcp.json
    reason: Internal gateway, approved in SEC-1234
    owner: platform-security@example.com
    expires: 2027-03-31
```

## Keys

| Key | Type | Default | Command line | Meaning |
|---|---|---|---|---|
| `format` | `console`, `json`, `json-v1` or `sarif` | `console` | `--format` | The report format |
| `severity` | `critical`, `high`, `medium`, `low` or `info` | `low` | `--severity` | The lowest severity a report lists |
| `fail-on` | `critical`, `high`, `medium`, `low` or `none` | `critical` | `--fail-on` | Exit 1 when an open finding is at or above this severity; `none` never fails. The default was `none` before 0.7.0 |
| `output` | path | stdout | `-o`, `--output` | Write the report to this file |
| `include-user-config` | boolean | `false` | `--include-user-config` | Also read this user's state outside the project (`~/.claude.json`, Codex's config, the launcher caches, editor extensions) |
| `ignore-paths` | list or comma-separated string | none | `--ignore-paths` | Paths to skip |
| `rules` | list or comma-separated string | every rule | `--rules` | Run only these rules |
| `exclude-rules` | list or comma-separated string | none | `--exclude-rules` | Turn these rules off everywhere |
| `verbose` | boolean | `false` | `-v`, `--verbose` | Progress on stderr; the console report shows each finding's fingerprint |
| `score` | boolean | `false` | `--score` | Show the security score and grade |
| `owasp-report` | boolean | `false` | `--owasp-report` | Print the OWASP coverage matrix instead of the findings |
| `compliance` | framework name | none | `--compliance` | Print a compliance report instead of the findings |
| `verify-secrets` | boolean | `false` | `--verify-secrets` | Check whether detected keys are live (network) |
| `diff` | git ref | none | `--diff` | Report only findings in files changed since the ref |
| `llm-scan` | boolean | `false` | `--llm-scan` | Ask a model about tool metadata (network unless the model is local) |
| `max-feed-age` | whole number of days, 0 or more | `3` | `--max-feed-age` | When the malicious-release and advisory feeds count as stale |
| `fail-on-stale-feed` | `true` | `false` | `--fail-on-stale-feed` | Exit 2 after the report when a feed is stale |
| `waivers` | list of waivers | none | none | Accepted findings, each with a rule, a reason, an owner and an `expires` date ([waivers](../how-to/suppress-and-baseline.md#accept-a-finding-with-a-waiver)) |
| `baseline` | path, relative to the scanned directory | none | `--baseline` | Suppress the findings recorded in this baseline file or SARIF report ([baseline](../how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository)) |
| `inline-suppressions` | boolean | `true` | none | `false` turns `aak-ignore` comments off for this repository |
| `sarif-suppressed` | `include` or `omit` | `include` | `--sarif-suppressed` | Whether SARIF keeps suppressed findings as results carrying `suppressions[]` |

A malformed value of `fail-on`, `max-feed-age`, `waivers`, `baseline`,
`inline-suppressions` or `sarif-suppressed` makes `aak scan` print the problem
and exit 2, naming the waiver entry when it is one. A `fail-on:` key with no
value counts as unset.

## Command line only

These flags have no key, so a repository's own `.agent-audit-kit.yml` cannot
turn them on:

| Flag | Why it has no key |
|---|---|
| `--probe-tls` | It connects to hosts and ports the repository names |
| `--no-suppressions` | It exists to ignore what the repository's own comments and config accept |
| `--create-baseline FILE` | It writes a file and changes the exit code; it is an adoption step, not a setting |
| `--show-suppressed` | A console listing for the person running the scan |
| `--config PATH` | It chooses the file itself |
| `--ci` | Shorthand for `--format sarif --fail-on high -o agent-audit-results.sarif` |

## When you scan someone else's repository

The scanned directory's `.agent-audit-kit.yml` is read by default, so a
repository can set its own `exclude-rules`, `ignore-paths`, waivers and
baseline. That is what you want for your own project. For a repository you did
not write, those are its author's claims: pass `--no-suppressions` to ignore
its `aak-ignore` comments, waivers and baseline, and `--config` pointing at a
file of your own (an empty one is no config) to ignore the rest.

## See also

- [Suppress findings and adopt a baseline](../how-to/suppress-and-baseline.md)
- [CLI reference](../cli.md)
