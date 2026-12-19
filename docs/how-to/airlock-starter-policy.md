# Start an agent-airlock policy from a scan

AAK finds what is wrong in an agent's configuration. [agent-airlock](https://github.com/sattyamjjain/agent-airlock)
checks the agent's tool calls while it runs. `aak scan --airlock-policy-out FILE` joins the two: from the
findings a scan reports, it writes a first agent-airlock policy file that refuses what the scan flagged.

```bash
aak scan . --airlock-policy-out airlock-policy.toml
airlock policy check airlock-policy.toml
```

The scan runs and reports as it always does; the policy is one more file from the same run. FILE must not
exist yet: a starter policy is meant to be edited, so AAK never overwrites one, and it exits 2 before
scanning when the file is there. The option is command line only. A repository's `.agent-audit-kit.yml`
cannot set it.

## It never allows anything

The file only refuses or tightens. It allows no tool and no server, since a tool that approved servers or
tools on its own would do the thing AAK warns about:

- `allowed_tools` is always empty and `default_deny` is always `true`, so agent-airlock refuses every
  tool until you list the ones you trust;
- every other entry is a deny: `denied_tools`, `[capability_policy] denied`, and a
  `[shell_command_policy]` whose `default` is `"deny"`. A denied tool stays refused after you fill the
  allowlist, because agent-airlock checks the deny list first.

AAK parses the file before writing it and refuses to write anything else.

## What maps to what

| The scan flagged | The policy gets |
|---|---|
| A tool, by name: a finding on its description (AAK-POISON-*), a poisoned tool in a server card (AAK-MCP-CARD-001), or the same found by `--live` | That tool in `denied_tools`. `*`, `?` and `[` in its name are escaped, so the pattern matches that name alone |
| A config that lets shell commands run with no one asking (AAK-TRUST-003, AAK-TRUST-011, AAK-PERM-AUTOAPPROVE-001, AAK-PERM-ASK-BYPASS-001, AAK-CODEX-001), or a tool that runs the model's input in a shell (AAK-MCP-TOOL-ARG-OSCMD-001, AAK-SHELL-QUOTED-INTERP-001, AAK-SHELL-DEFAULT-PROFILE-001) | `[shell_command_policy]` with `default = "deny"`, and `PROCESS_SHELL` in `[capability_policy] denied` |
| A tool that fetches a URL the model chose (AAK-SSRF-*, AAK-MCP-SSRF-*, AAK-LANGCHAIN-SSRF-*) | `NETWORK_HTTP` and `NETWORK_ARBITRARY` in `[capability_policy] denied` |
| A server, by name | A comment naming it and its rules. The policy has no server list |
| Anything else (secrets, supply chain, hooks, client settings, transport, ...) | A comment counting it by rule id |

Above each entry a comment names the findings behind it, worst first. Example, from a project with one
poisoned tool, a settings file that allows `Bash(*)` and a tool handler that fetches any URL:

```toml
schema_version = 1
default_deny = true
allowed_tools = []
denied_tools = [
  # AAK-POISON-002 (CRITICAL) at .mcp.json:7
  "search_notes",
]

# Servers the scan flagged. policy_v1 has no server list, so remove, pin or
# replace them in the client's config:
#   'notes': AAK-MCP-005, AAK-POISON-002

# Findings with no entry here (the scan's report has each one):
#   AAK-IPI-WILD-CORPUS-001: 1
#   AAK-MCP-018: 1
#   AAK-TAINT-004: 1
#   AAK-TRUST-007: 1

[capability_policy]
# AAK-SSRF-001 (CRITICAL) at server.py:19
# AAK-SSRF-004 (HIGH) at server.py:19
# AAK-SSRF-005 (HIGH) at server.py:19
# and 2 more
denied = ["NETWORK_ARBITRARY", "NETWORK_HTTP", "PROCESS_SHELL"]

[shell_command_policy]
# AAK-TRUST-003 (HIGH) at .claude/settings.json:1
default = "deny"
```

The file opens with a header comment saying what it is, left out above.

## Limits

- It is a start, not a review. Most findings map to no policy entry. Fix those where the report says.
- agent-airlock's own check is the authority: run `airlock policy check FILE`. AAK checks the file
  against the `policy_v1` schema of agent-airlock v1.3.5 only. It needs agent-airlock 0.13.0 or later,
  the first release that reads policy files.
- The findings are the ones the report lists: below `--severity`, suppressed, hidden in the advisory
  tier or outside a `--diff` range, a finding adds nothing. A clean scan gives the empty allowlist alone.
- A tool name comes from the finding's evidence. A name holding a single quote, or a character no TOML
  string can hold, is not denied. A finding in a tool handler's source code names no tool, so it maps
  only through the capability and shell entries.
- The names are the ones the server lists. Where your agent sees a tool under a prefix, such as
  `mcp__server__tool`, adjust the pattern.
- `[capability_policy]` judges only the capabilities a tool declares with agent-airlock's `@requires`. A
  tool that declares none is not affected by those denies.
- `[shell_command_policy]` judges tools that take a `command` or `cmd` argument. With `default = "deny"`
  it refuses every command until you add `allow` rules.
- A server cannot be denied in `policy_v1`. Remove, pin or replace a flagged server in the client's own
  config.
- If the scan was incomplete (a scanner failed, `--llm-scan` or `--live` missed something), the header
  says so: what it did not read is not in the file.
- The file is written readable by all and writable by you only. agent-airlock refuses, on POSIX, a
  policy file that group or others can write.
