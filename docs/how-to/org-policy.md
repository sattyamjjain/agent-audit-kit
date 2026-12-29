# Org policy

A platform team that runs AAK across many repositories wants three things a
repository's own `.agent-audit-kit.yml` cannot give it: settings every
repository starts from, a floor no repository can loosen (`fail-on: none` in a
repository's config, an `exclude-rules` entry, a long waiver), and lists of the
MCP servers, hosts and packages the organization allows or denies. An org policy
is one YAML file that holds all three, read by every scan.

## Write the policy

```yaml
schemaVersion: policy-v1
name: acme-platform
defaults:               # .agent-audit-kit.yml keys; a repository may change them
  severity: low
floor:                  # a repository or a flag may only make these stricter
  fail-on: high
  severity: medium
  max-feed-age: 7
  fail-on-stale-feed: true
  allow-scanner-failure: false
  locked-rules: [AAK-MCP-001, "AAK-SECRET-*"]
  allowed-ignore-paths: ["vendor/**", "third_party/**"]
  waivers: {max-days: 90, forbid-rules: ["AAK-SECRET-*"]}
severity-overrides:
  AAK-HOOK-004: medium
servers:
  allow: ["npm:@modelcontextprotocol/server-*", "image:ghcr.io/acme/*", "host:*.acme.internal"]
  deny: ["npm:local-commander-agent"]
hosts:
  allow: ["*.acme.internal", "api.githubcopilot.com"]
  deny: ["*.ngrok.io"]
packages:
  deny: ["pypi:litellm==1.107.0", "npm:event-stream"]
```

Check it before you publish it:

```bash
aak policy validate acme-policy.yml
```

[Org policy file](../reference/policy.md) lists every key.

## Point every scan at it

Set it where the repository cannot change it: the CI template the platform team
owns, a runner image, or a group-level CI variable.

```bash
export AAK_ORG_POLICY=/etc/aak/acme-policy.yml
aak scan .
```

`--org-policy SOURCE` does the same for one run and wins over the variable. In
the GitHub Action, set the `org-policy` input in the workflow your team owns.

A policy can live at an https URL instead, pinned to its SHA-256:

```bash
aak scan . --allow-policy-fetch \
  --org-policy 'https://policies.acme.example/aak.yml#sha256=<64 hex digits>'
```

The download happens only with `--allow-policy-fetch` on the command line: https
only, public addresses only, at most 1 MB in 10 seconds, and the bytes must match
the pin. The copy is kept in `AAK_HOME/policy-cache/`, so later runs read it with
no network and no flag. A private policy is downloaded by your CI system, with its
own credentials, and passed as a path.

A repository can opt in on its own with `extends: path/to/policy.yml` (or a
pinned URL) in its `.agent-audit-kit.yml`, but it can delete that line too. CI
that needs the guarantee passes the hash it expects:

```bash
aak scan . --require-policy-sha256 <64 hex digits>
```

The scan exits 2 when the policy in force has another hash, or when there is
none.

## What the floor does

The settings are merged in this order, lowest first: AAK's defaults, the
policy's `defaults`, the repository's config, the command line. Then the floor
raises whatever is looser than it, and prints one line per change on stderr:

```text
policy acme-platform (sha256 1a2b3c4d): --fail-on none raised to high
policy acme-platform (sha256 1a2b3c4d): exclude-rules AAK-MCP-001 in .agent-audit-kit.yml not excluded: locked
```

- `fail-on` raises a looser gate; `severity` lowers a reporting floor set above
  it; `max-feed-age` caps a larger age (or 0, which turns the test off).
- `fail-on-stale-feed: true` and `include-advisory: true` turn those on;
  `allow-scanner-failure: false` refuses `--allow-scanner-failure`.
- A rule in `locked-rules` runs whatever `--rules`, a preset or `exclude-rules`
  says, and no `aak-ignore` comment, waiver or baseline suppresses it. The six
  AAK-ORGPOLICY rules are always locked while the policy has an allow or deny
  list.
- An `ignore-paths` entry outside `allowed-ignore-paths` is scanned anyway.
- A waiver on a rule `forbid-rules` names (or a locked one) is dropped, and one
  ending more than `max-days` from today ends on that day instead.

`aak policy show` prints every setting a scan of that directory would use, where
each came from (`default`, `org-default`, `repo`, `cli`, `floor`), the clamps and
the locked rules, without scanning. Every report names the policy too: the JSON
report's `policy`, the SARIF run's `policy` property and a console footer line.

## When a change loosens the config

A pull request can edit `.agent-audit-kit.yml` beside the code it changes. With
`--diff REF`, `aak scan` compares each config it used with the version the diff
starts from, and prints a warning that names what got looser: rules turned off,
paths ignored, a lower `fail-on`, a higher `severity`, waivers, another baseline or
an edit to the one in use. The warning is on stderr or in the console footer, in the
JSON and SARIF reports, and in the job summary and pull-request comment. It gates
nothing; the floor above is what holds a setting. A scan without `--diff` has no
older version to compare with and says nothing, and that includes the GitHub Action,
which has no `diff` input. A setting given on the command line is not compared. Pass
`--diff` on the command line: a `diff` key in the config is the pull request's to
change too.

## Network switches in `defaults`

`verify-secrets: true` and `llm-scan: true` in a policy's `defaults` turn those on
when `--org-policy` or `AAK_ORG_POLICY` names the policy. They are ignored, with a
note, when the repository's own `extends` names it, and in a repository's config:
both send something out of the machine, which the scanned repository must not choose.

## Severity overrides

`severity-overrides` maps a rule id, or a prefix ending in `*`, to the severity
reported. The policy's apply first, then the repository's own
`severity-overrides` key. Under a policy a repository's override may only raise a
severity, unless the floor sets `repo-may-lower-severity: true`. An overridden
finding keeps its rule's own severity in `originalSeverity`. Overrides apply after
the scan, so they never change which findings a scan makes, only their level, and
a finding that records an incomplete run keeps its severity.

## Allow and deny lists

| Rule | Reports |
|---|---|
| AAK-ORGPOLICY-SERVER-DENIED-001 (HIGH) | An MCP server matching `servers.deny` |
| AAK-ORGPOLICY-SERVER-UNAPPROVED-001 (MEDIUM) | An MCP server matching nothing in a non-empty `servers.allow` |
| AAK-ORGPOLICY-HOST-DENIED-001 (HIGH) | A server, Agent Card or server card URL on a host matching `hosts.deny` |
| AAK-ORGPOLICY-HOST-UNAPPROVED-001 (MEDIUM) | Such a URL on a host matching nothing in a non-empty `hosts.allow` |
| AAK-ORGPOLICY-PACKAGE-DENIED-001 (HIGH) | A declared, locked or launched package matching `packages.deny` |
| AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001 (MEDIUM) | An MCP server launch of a package not in a non-empty `packages.allow` |

Each reports nothing without a policy, or when its list is empty. The policy's
`severity-overrides` can change their severity like any other rule's.

## Every report path

The policy and `severity-overrides` apply wherever AAK reports, so a finding has
one severity everywhere: `aak check-file` and `aak scan --stdin`, the config-gate
hooks (which deny on the overridden severity, and deny an edit that adds a server
the policy denies), the editor diagnostics, the MCP server's `aak_scan_project` and
`aak_check_config`, `aak score` and its badge, `aak notify`, `aak report` and
`aak evidence`. Those paths read the policy from `AAK_ORG_POLICY`, else the
config's `extends`, and never download one (a URL must be in the cache); only
`aak scan` takes `--org-policy`, `--allow-policy-fetch` and
`--require-policy-sha256`.

`aak diff` reads `AAK_ORG_POLICY`: with a floor `fail-on`, a new result at or above
it fails the diff even when the CI file leaves `--fail-on-new` out.

The hooks also treat an edit to `.agent-audit-kit.yml` that adds, changes or
removes `extends`, or that lowers a rule with `severity-overrides`, as one that
weakens them: the agent is told to ask you.

## What it does not do

- A policy cannot add custom rule files: they resolve inside the repository that
  defines them.
- The hooks keep their own threshold (`gate.fail-on`, HIGH by default); the
  floor's `fail-on` is for CI exit codes.
