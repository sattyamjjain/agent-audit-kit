# Monorepos: nested configs

A monorepo can give each package its own `.agent-audit-kit.yml`. The config at
the root of the scan still sets everything about the scan; a config in a
subdirectory sets only what applies to the files below it.

```text
repo/
  .agent-audit-kit.yml          # the root config: fail-on, format, rules, extends, ...
  packages/
    payments/
      .agent-audit-kit.yml      # owner, exclusions, waivers for packages/payments/
      .mcp.json
    search/
      .mcp.json                 # governed by the root config alone
```

```yaml
# packages/payments/.agent-audit-kit.yml
owner: payments-platform@example.com
business-unit: payments
exclude-rules: [AAK-SUPPLY-005]
ignore-paths: [fixtures]          # packages/payments/fixtures
severity-overrides:
  AAK-MCP-010: critical
waivers:
  - rule: AAK-MCP-009
    path: .mcp.json               # packages/payments/.mcp.json
    reason: Internal gateway, approved in SEC-1234
    owner: payments-platform@example.com
    expires: 2027-03-31
```

## What a nested config may set

| Key | Below the nested config |
|---|---|
| `ignore-paths` | Paths relative to its directory; an entry that leaves it (`..`, an absolute path) is ignored with a warning, and `.` is the whole directory |
| `exclude-rules` | Added to the exclusions of every config above it |
| `severity-overrides` | Laid over the root's and every config's above it, key by key, the nearest winning |
| `custom-rules` | Rule files that must resolve inside its directory; their rules judge only the files there ([custom rules](custom-rules.md)) |
| `waivers` | A waiver's `path` is relative to its directory, and one without a `path` covers the whole directory; a `path` that leaves it is an error |
| `inline-suppressions` | The nearest config's value decides whether `aak-ignore` comments count |
| `include-advisory` | The nearest config's value decides whether advisory-tier findings are listed |
| `owner`, `business-unit` | Only a nested config reads them; the JSON report writes them as `owner` and `businessUnit` on each finding below it, SARIF as `aakOwner` and `aakBusinessUnit` |

Any other key (`fail-on`, `severity`, `format`, `rules`, `baseline`, `extends`,
the `accepts_*` keys, ...) applies to the whole scan, so only the root config
sets it; in a nested config it is ignored with a warning on stderr. The
[configuration reference](reference/configuration.md) marks each key.

A finding is governed by every config from the root down to the nearest one
above its file. Lists append: a nested `exclude-rules`, `ignore-paths` or
`waivers` adds to what the configs above it set. Single values and maps
override: the nearest `include-advisory`, `inline-suppressions`, `owner` and
`business-unit`, and the nearest entry for each `severity-overrides` key, win.
The command line still wins over every config: `--include-advisory` lists
advisory findings everywhere, `--no-suppressions` ignores every waiver and
comment.

## Under an org policy

A nested config never gets below an [org policy's](how-to/org-policy.md) floor,
just as the root config cannot: a locked rule stays on whatever a nested
`exclude-rules` or waiver says, an ignored path outside `allowed-ignore-paths`
is scanned, the floor's waiver bounds apply to nested waivers, a nested
`severity-overrides` lowers a severity only when the floor sets
`repo-may-lower-severity: true`, and the floor's `include-advisory: true` lists
advisory findings in every subtree. Each change prints one line on stderr, as
for the root's; a dropped exclusion, ignored path or waiver names the nested
config it came from.

## Every surface gives the same answer

`aak scan`, `aak check-file`, `aak scan --stdin`, the language server, the
config-gate hooks, `aak score`, `aak notify`, `aak report`, `aak evidence` and
the MCP server's tools read the nested configs the same way, so a file below
one has the same findings and severities in each. A one-file check reads only
the configs on that file's path, not the whole tree.

A one-file check finds its project root by walking up from the file: the highest
`.agent-audit-kit.yml` at or below the nearest `.git`. Keep a config at the
repository root (an empty file will do) so that root is the one `aak scan` reads;
with no root config, the nearest nested one is taken for the root, as it always
was, and the editor and the hooks then judge its package alone. `aak check-file
--project-root` names the root outright.

## Seeing the tree

`aak scan --list-configs` prints each config, the directory it governs and what
it sets, then exits without scanning:

```text
Root: .agent-audit-kit.yml
packages/payments/.agent-audit-kit.yml (governs packages/payments/)
  owner: payments-platform@example.com
  business-unit: payments
  ignore-paths: packages/payments/fixtures
  exclude-rules: AAK-SUPPLY-005
  severity-overrides: AAK-MCP-010=critical
  waivers: 1
```

## One code-scanning category per package

`aak scan --format sarif --split-by-config` writes one SARIF run for the root
config and one for each nested config, each with its own `automationDetails.id`
(`agent-audit-kit/` for the root, `agent-audit-kit/packages/payments/` for the
package), so GitHub code scanning tracks each package's alerts as a category of
its own. Every config gets a run, with or without results, so a package's alerts
close when its last finding is fixed. Leave the upload step's `category` input
unset: it would name one category for every run. Without `--split-by-config`, the
SARIF holds one run, and each result's `aakConfig` property names the config that
governs it ([SARIF output](reference/sarif.md)).

## Limits

- At most 1,000 nested configs are read, in the walk's sorted order. A tree with
  more is reported INCOMPLETE (AAK-INTERNAL-SCANNER-FAIL against the first one
  left unread) and the scan exits 1 unless `--allow-scanner-failure`.
- Discovery is one walk of the project, pruned as the scanners prune theirs: it
  does not enter `node_modules/`, the other vendored and generated directories
  the scanners skip, `.claude/worktrees/`, a symbolic link to a directory, or a
  path the root config's `ignore-paths` names.
- A nested config the capped reader refuses (over 1 MB, not a regular file,
  YAML nested or aliased past its bounds) is not used, and the scan is
  INCOMPLETE. One that does not parse as YAML, or holds a malformed value, is an
  error (exit 2), as a malformed root config is.
- A nested `exclude-rules` or `ignore-paths` removes findings where the root's
  would, before the engine's stand-downs, so a finding that stood down for an
  excluded rule's is reported.
- `baseline` stays a root key: one baseline per scan, its paths relative to the
  scanned directory.
- A custom rule id must be unique in the scan: a nested rule file that repeats
  an id another file defines is refused, and the scan is INCOMPLETE.

## Timing

[`benchmarks/large_repo/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/large_repo/RESULTS.md)
publishes `aak scan` over a synthetic 200-package monorepo with a nested config
in every package: files per second and peak memory, with the machine and its
load, reproduced with `make large-repo-bench`.
