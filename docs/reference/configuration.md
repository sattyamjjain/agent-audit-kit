# Configuration file

`aak scan` reads `.agent-audit-kit.yml` from the scanned directory, or the file
`--config PATH` names. Every key is optional. A flag given on the command line
wins over the same key in the file; the file supplies the default. The file is
read as the scanners read a repository's YAML: a regular file of at most 1 MB,
nested no deeper than 100 levels. A file that is not a YAML mapping is treated
as no config. A key `aak scan` does not know is ignored with a warning on
stderr that names it, and the key it probably means when one is close, so a
typo such as `fail_on` does not pass silently.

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

In a monorepo a subdirectory can hold its own `.agent-audit-kit.yml`. It sets
only the keys the **Nested config** column marks `yes` or `only`, for the files
below it; any other key in it applies to the whole scan and is ignored with a
warning. See [Monorepos](../monorepo.md).

## Keys

The tables on this page are written from `agent_audit_kit/commands/_config_keys.py`
(`make reference`).

<!-- config-keys:begin -->
| Key | Type | Default | Command line | Nested config | Since | Meaning |
|---|---|---|---|---|---|---|
| `format` | `console`, `json`, `json-v1`, `sarif`, `compact`, `junit`, `gitlab-sast`, `csv` or `html` | `console` | `--format` | no | 0.2.0 | The report format |
| `severity` | `critical`, `high`, `medium`, `low` or `info` | `low` | `--severity` | no | 0.2.0 | The lowest severity a report lists |
| `fail-on` | `critical`, `high`, `medium`, `low` or `none` | `critical` | `--fail-on` | no | 0.2.0 | Exit 1 when an open finding is at or above this severity; `none` never fails. The default was `none` before 0.7.0 |
| `include-user-config` | boolean | `false` | `--include-user-config` | no | 0.2.0 | Also read this user's state outside the project (`~/.claude.json`, Codex's config, the launcher caches, editor extensions, LM Studio's version) |
| `ignore-paths` | list or comma-separated string | none | `--ignore-paths` | yes | 0.2.0 | Paths to skip; in a nested config, relative to its directory |
| `rules` | list or comma-separated string | every rule | `--rules` | no | 0.2.0 | Run only these rules |
| `exclude-rules` | list or comma-separated string | none | `--exclude-rules` | yes | 0.2.0 | Turn these rules off everywhere; in a nested config, below its directory |
| `custom-rules` | paths, folders or globs, relative to this file | none | `--custom-rules` | yes | 0.7.0 | Rule files of your own checks to run beside AAK's rules; each must resolve inside the scanned project, and a nested config's inside its own directory, whose files alone they judge ([custom rules](../custom-rules.md)) |
| `verbose` | boolean | `false` | `-v`, `--verbose` | no | 0.2.0 | Progress on stderr; the console report shows each finding's fingerprint |
| `score` | boolean | `false` | `--score` | no | 0.2.0 | Show the security score and grade |
| `owasp-report` | boolean | `false` | `--owasp-report` | no | 0.2.0 | Print the OWASP coverage matrix instead of the findings |
| `compliance` | framework name (as `--compliance` takes it) | none | `--compliance` | no | 0.2.0 | Print a compliance report instead of the findings |
| `diff` | git ref | none | `--diff` | no | 0.2.0 | Report only findings in files changed since the ref |
| `max-feed-age` | whole number of days, 0 or more | `3` | `--max-feed-age` | no | 0.6.37 | When the malicious-release and advisory feeds count as stale |
| `max-scan-time` | whole number of seconds, 0 or more | `1800` | `--max-scan-time` | no | 0.7.17 | Stop the scanners after this many seconds and report the scan INCOMPLETE (0: no limit) |
| `fail-on-stale-feed` | `true` | `false` | `--fail-on-stale-feed` | no | 0.6.37 | Exit 2 after the report when a feed is stale |
| `waivers` | list of waivers | none | none | yes | 0.7.0 | Accepted findings, each with a rule, a reason, an owner and an `expires` date ([waivers](../how-to/suppress-and-baseline.md#accept-a-finding-with-a-waiver)) |
| `baseline` | path, relative to the scanned directory | none | `--baseline` | no | 0.7.0 | Suppress the findings recorded in this baseline file or SARIF report ([baseline](../how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository)) |
| `inline-suppressions` | boolean | `true` | none | yes | 0.7.0 | `false` turns `aak-ignore` comments off for this repository, or below a nested config |
| `sarif-suppressed` | `include` or `omit` | `include` | `--sarif-suppressed` | no | 0.7.0 | Whether SARIF keeps suppressed findings as results carrying `suppressions[]` |
| `include-advisory` | boolean | `false` | `--include-advisory` | yes | 0.7.0 | Also list the findings of advisory-tier rules, posture checks that fire on nearly every config (AAK-MCP-ATTEST-001); without it a report counts them and leaves them out, and so do the score and `fail-on` |
| `extends` | path inside the project, or an https URL ending `#sha256=<hex>` | none | none | no | 0.7.0 | An org policy to run under ([org policy](../how-to/org-policy.md)); `--org-policy` and `AAK_ORG_POLICY` take precedence, and a URL is downloaded only with `--allow-policy-fetch` |
| `severity-overrides` | rule id or `PREFIX-*` to a severity | none | none | yes | 0.7.0 | Every report gives these rules another severity, after the advisory tier and before the score and `fail-on` (the hooks decide on it too); under an org policy an override may only raise one unless the policy's floor sets `repo-may-lower-severity: true` |
| `gate` | map | none | none | no | 0.7.0 | The config-gate hooks' settings, in the table below; each can only make the hooks stricter than the hook command and the environment set them ([config-gate hooks](../config-gate.md#settings)) |
| `owner` | text | none | none | only | 0.7.0 | Who owns the files below this nested config; reports name it on each finding there ([monorepos](../monorepo.md)) |
| `business-unit` | text | none | none | only | 0.7.0 | The business unit those files belong to; reports name it beside `owner` |
| `accepts_locale_coverage_gap` | boolean | `false` | none | no | 0.3.26 | `true`, with a non-empty `justification`: AAK-EU-AI-ACT-ART15-LOCALE-001 reports nothing in this repository |
| `accepts_sampling_risk` | boolean | `false` | none | no | 0.3.24 | `true`, with a non-empty `justification`: AAK-MCP-SAMPLING-001 does not report the server's source |
| `accepts_stateless_migration_risk` | boolean | `false` | none | no | 0.3.25 | `true`, with a non-empty `justification`: AAK-MCP-STATELESS-001 to -004 report nothing in this repository |
| `accepts_stdio_risk` | boolean | `false` | none | no | 0.3.3 | `true`, with a non-empty `justification`: AAK-ANTHROPIC-SDK-001 reports nothing in this repository |
| `justification` | text | none | none | no | 0.3.3 | Why the risk an `accepts_*` key accepts is acceptable; without it the key does nothing |
<!-- config-keys:end -->

A malformed value of `fail-on`, `max-feed-age`, `waivers`, `baseline`,
`inline-suppressions` or `sarif-suppressed` makes `aak scan` print the problem
and exit 2, naming the waiver entry when it is one. A `fail-on:` key with no
value counts as unset.

### `gate:` keys

Under `gate:`, read by the config-gate hooks (`aak hook`), never by `aak scan`.
Each can only make the hooks stricter than the hook command and the environment
set them; a looser value is ignored with a note.

<!-- config-gate:begin -->
| Key | Values | Default | Since | Meaning |
|---|---|---|---|---|
| `fail-on` | `critical`, `high`, `medium`, `low` or `info` | `high` | 0.7.0 | The hooks deny an edit that adds a finding at or above this severity |
| `on-failure` | `allow` or `block` | `block` | 0.7.0 | `block` denies an edit to a gated file the hooks cannot check; `allow` lets it through with a note |
| `shell` | `off`, `warn` or `block` | `block` | 0.7.0 | `block` denies a launch or install command the feeds list, `warn` only notes it, `off` does not look |
<!-- config-gate:end -->

## Command line only

These settings have no key, so a repository's own `.agent-audit-kit.yml` cannot
choose them. The same name as a key in the file is ignored with a warning that
names the flag:

<!-- config-cli-only:begin -->
| Flag | Why it has no key |
|---|---|
| `-o`, `--output` | A scanned repository must not choose where `aak scan` writes a file. The config's `output` was read before 0.7.0 |
| `--verify-secrets` | It sends each key found in the scanned files to the service that issued it. An org policy the operator names (`--org-policy`, `AAK_ORG_POLICY`) may turn it on in its `defaults`. The config's `verify-secrets` was read through 0.7.17 |
| `--llm-scan` | It sends tool descriptions and skill text to a model. An org policy the operator names (`--org-policy`, `AAK_ORG_POLICY`) may turn it on in its `defaults`. The config's `llm-scan` was read through 0.7.17 |
| `--probe-tls` | It connects to hosts and ports the repository names |
| `--live` | It starts the programs the repository's configs name and connects to its servers |
| `--yes` | It approves starting those programs without asking |
| `--live-server NAME` | Part of `--live`, which has no key |
| `--live-timeout SECONDS` | Part of `--live`, which has no key |
| `--live-env NAME` | It chooses which of your environment variables reach a server the repository names |
| `--live-allow-private` | It lets `--live` reach servers at private addresses |
| `--live-out FILE` | It writes a file |
| `--no-suppressions` | It exists to ignore what the repository's own comments and config accept |
| `--create-baseline FILE` | It writes a file and changes the exit code; it is an adoption step, not a setting |
| `--extra-report FORMAT=PATH` | It writes files, and a scanned repository must not choose where `aak scan` writes one |
| `--airlock-policy-out FILE` | It writes a file, and a scanned repository must not choose where `aak scan` writes one |
| `--show-suppressed` | A console listing for the person running the scan |
| `--org-policy SOURCE` | The org policy is the platform team's, set outside the repository (`AAK_ORG_POLICY` too); the config's `extends` is the form a repository can delete |
| `--allow-policy-fetch` | It downloads the policy a URL names, and the repository's `extends` may name the URL |
| `--require-policy-sha256 HEX` | It is the check that the policy in force is the platform team's |
| `--config` | It chooses the file itself |
| `--list-configs` | A listing of the nested configs for the person running the scan; it scans nothing |
| `--split-by-config` | It changes how many runs the SARIF file holds, which the CI step that uploads it must expect |
| `--ci` | Shorthand for `--format sarif --fail-on high -o agent-audit-results.sarif` |
<!-- config-cli-only:end -->

## When you scan someone else's repository

The scanned directory's `.agent-audit-kit.yml` is read by default, so a
repository can set its own `exclude-rules`, `ignore-paths`, waivers and
baseline. That is what you want for your own project. For a repository you did
not write, those are its author's claims: pass `--no-suppressions` to ignore
its `aak-ignore` comments, waivers and baseline, and `--config` pointing at a
file of your own (an empty one is no config) to ignore the rest.

## See also

- [Suppress findings and adopt a baseline](../how-to/suppress-and-baseline.md)
- [Monorepos: nested configs](../monorepo.md)
- [Environment variables](environment.md)
- [CLI reference](../cli.md)
