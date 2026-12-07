# Pin and verify MCP tools

An MCP server you approved can change after you approved it: a new release rewrites
a tool description, or someone edits the launch line in your config. Pinning records
what you approved, and verifying tells you when it moved.

## Pin

```bash
aak pin .
```

`aak pin` writes a SHA-256 of each server's launch (`command`, `args`, `url`, `type`
and the names of its `env` keys) and of each tool definition the project's MCP config
files list (its name, description, input and output schemas, annotations and title)
to `.agent-audit-kit/tool-pins.json`. Env values never go into the file, so a rotated
token is not a change. Commit the file with the config.

It reads config files, not code. A tool a server registers in its source
(`@mcp.tool()`) is pinned only when a config lists it in a `tools` array, or with
`--live` (below).

## Verify

```bash
aak verify .
```

| Exit | Meaning |
|:----:|---|
| 0 | every server and tool matches its pin |
| 1 | a tool or server changed, was added or was removed |
| 2 | the pin file cannot be read, or the check failed |

`aak scan` makes the same comparison whenever the pin file exists and reports each
difference as a finding: `AAK-RUGPULL-001` (changed, CRITICAL), `AAK-RUGPULL-002`
(added, HIGH) and `AAK-RUGPULL-003` (removed, MEDIUM). A scan in CI therefore fails
on a changed launch without a separate step.

## Accept a change

When the change is one you meant, look at it in `git diff` (the pin file holds
hashes, not the old definitions), then pin again and commit the new pin file in the
same reviewed change:

```bash
aak pin .
git add .agent-audit-kit/tool-pins.json
```

## Pin what a server lists when it runs

A config often holds no tool definitions: the server sends them when it starts.
`aak pin --live` starts each stdio server after you approve it, lists its tools,
prompts and resources, and pins them as `live:<server>/<tool>` entries. It never calls
a tool. `aak verify --live` and `aak scan --live` list them again and report a change
with evidence starting `[live]`. [Live enumeration](../live.md) says what starts,
what is sent and how to run it in CI.

## Check on a schedule

A server that behaves for a few calls and then rewrites its tool metadata passes
every check run at approval time. Run the comparison again later:

```bash
aak watch . --once                 # one check, for cron or a scheduled CI job
aak watch . --interval 600         # every 10 minutes until stopped
```

`--once` exits as `aak verify` does. Without it, `aak watch` reports a drift and goes
on, and `--webhook URL` (or `AAK_WEBHOOK_URL`) posts each drift to a chat channel.

## Related

- [Secure your MCP server](../guides/secure-your-mcp-server.md#pin-the-launch-your-users-copy)
  pins the launch line a server's README tells users to copy.
- The tutorial's [step 7](../tutorials/first-scan.md#7-pin-the-config-and-catch-a-change)
  runs pin, verify and re-pin end to end.
