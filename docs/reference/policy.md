# Org policy file

An org policy is one YAML file, `schemaVersion: policy-v1`, that a platform team
names to every scan with `aak scan --org-policy SOURCE` or the `AAK_ORG_POLICY`
variable. [Org policy](../how-to/org-policy.md) explains how to roll one out;
this page lists every key. The tables below are written from
[`schema/policy-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/policy-v1.schema.json)
by `scripts/gen_reference.py`, so they change with the schema. Point an editor at
that schema for completion:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/schema/policy-v1.schema.json
schemaVersion: policy-v1
name: acme-platform
```

`aak policy validate FILE` checks a file the way a scan reads it, and refuses a
rule id the release does not know, which a scan only warns about.

## Keys

<!-- policy-keys:begin -->
### Top level

| Key | Type | Required | Meaning |
|---|---|---|---|
| `schemaVersion` | `policy-v1` | yes | Always `policy-v1`. |
| `name` | text | yes | The policy's name, printed in every clamp line, finding and report (1 to 64 letters, digits, `.`, `_` or `-`). |
| `description` | text | no | Free text for the people who read the file; AAK does not read it. |
| `defaults` | map | no | Keys of .agent-audit-kit.yml applied under the repository's own config: a repository may change them. `custom-rules`, `waivers`, `baseline`, `extends` and `severity-overrides` are refused here. |
| `floor` | map | no | What a repository's config or a flag may only make stricter. |
| `severity-overrides` | map | no | Rule id or `PREFIX-*` to the severity reported. An exact id beats a prefix, a longer prefix a shorter one; the repository's own `severity-overrides` apply after these. |
| `servers` | map | no | MCP servers, judged by AAK-ORGPOLICY-SERVER-DENIED-001 and -UNAPPROVED-001. |
| `hosts` | map | no | Remote MCP and agent endpoints, judged by AAK-ORGPOLICY-HOST-DENIED-001 and -UNAPPROVED-001. |
| `packages` | map | no | Packages, judged by AAK-ORGPOLICY-PACKAGE-DENIED-001 (declared, locked or launched) and -UNAPPROVED-001 (MCP server launches only). |

### `floor`

| Key | Type | Required | Meaning |
|---|---|---|---|
| `fail-on` | `critical`, `high`, `medium`, `low`, `none` | no | The gate: a looser `--fail-on` or `fail-on` is raised to this. |
| `severity` | `critical`, `high`, `medium`, `low`, `info` | no | The highest reporting floor allowed: a `--severity` or `severity` above it is lowered to it. |
| `max-feed-age` | whole number, 1 or more | no | Days: a larger `max-feed-age`, or 0 (no age test), is brought down to it. |
| `fail-on-stale-feed` | boolean | no | `true` turns `--fail-on-stale-feed` on. |
| `allow-scanner-failure` | boolean | no | `false` refuses `--allow-scanner-failure`, so an incomplete scan always exits 1. |
| `include-advisory` | boolean | no | `true` lists advisory-tier findings and gates on them, as `--include-advisory` does. |
| `locked-rules` | list, at most 1,000 | no | Rules no `--rules`, preset, `exclude-rules`, waiver, `aak-ignore` comment or baseline can turn off. The AAK-ORGPOLICY rules are always locked while the policy has an allow or deny list. |
| `allowed-ignore-paths` | list, at most 1,000 | no | Path globs an `ignore-paths` entry must fall under (`vendor/**`); any other is scanned anyway. Absent: any path may be ignored. |
| `repo-may-lower-severity` | boolean | no | `true` lets a repository's `severity-overrides` lower a severity; by default they may only raise one. |
| `waivers` | map | no | Bounds on the repository's waivers. |

### `floor.waivers`

| Key | Type | Required | Meaning |
|---|---|---|---|
| `max-days` | whole number, 1 or more | no | A waiver's `expires` further out than this many days from the scan is brought in to that day. |
| `forbid-rules` | list, at most 1,000 | no | Rules no waiver may accept. |

### `servers` entries

`<kind>:<glob>`: kind npm, pypi or nuget (a launched package), image, host, name (the server's key) or command (its file name); `*` and `?` are the only wildcards.

### `hosts` entries

A host glob, `host:` optional: `*.example.com` matches every host below example.com at any depth; ports are ignored.

### `packages` entries

`<registry>:<name>`, optionally `==<version>` or `@<version>`: one package, never a glob.
<!-- policy-keys:end -->

## How patterns match

A server is judged by each of its identities: its key in the config (`name:`),
its command's file name (`command:`), each package a launcher in its command
line fetches (`npm:`, `pypi:`, `nuget:`), the image a `docker` or `podman` `run`
starts (`image:`, by repository and as written) and the host of its `url`
(`host:`). Deny wins over allow: a server any of whose identities matches a deny
pattern is AAK-ORGPOLICY-SERVER-DENIED-001, and, when the allow list holds
entries, one none of whose identities matches it is
AAK-ORGPOLICY-SERVER-UNAPPROVED-001.

Values are compared the way the registry compares names: npm and NuGet names and
images in lower case, PyPI names by PEP 503 (`mcp_server` is `mcp-server`), and
hosts as a client reads them, in lower case, IDNA names as punycode, without a
trailing dot or a port. `*` matches any run of characters, `.` and `/` included,
so `*.example.com` matches every host below `example.com` at any depth and
`npm:@acme/*` every package in the `@acme` scope. `?` matches one character.
There are no character classes and nothing is a regular expression.

A list holds at most 1,000 entries; a larger one is refused when the policy
loads. Matching costs a dictionary lookup for an entry with no wildcard and one
compiled pattern per group of entries that share a literal prefix, so a scan's
time grows with the servers it reads, not with the policy.

## Limits

- The file is read like a config a scan reads: at most 1 MB, a regular file,
  parsed by the bounded YAML reader. A file that reader refuses (nested or
  aliased past its bounds) costs the scan its policy, which it reports as
  AAK-INTERNAL-SCANNER-FAIL, so the run is incomplete and exits 1.
- Any other problem stops the scan with exit 2 before it starts: an unknown key,
  a wrong value, an `http://` URL or one without `#sha256=`, a hash that does not
  match, a download that failed or was not allowed.
- A policy has no `extends`: one level only, so a chain or a loop of policies
  cannot be written.
- A policy cannot name custom rule files, waivers or a baseline in `defaults`.
  They belong to the repository; custom rules only add findings, so they cannot
  loosen a floor. `locked-rules` and `severity-overrides` may name a custom
  rule's `CUSTOM-` id.
