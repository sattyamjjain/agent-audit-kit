# Live enumeration (opt-in): `aak scan --live`

A default scan reads tool definitions only where a file holds them: inline
`tools` in an MCP config, or a saved `tools/list` response. What a server
returns when it runs is never seen. `--live` asks the servers themselves: it
starts each configured stdio server you approve, connects to each https
server, lists their tools, prompts and resources, and runs the same
tool-poisoning checks the static rules run on a config's inline tools.

```bash
aak scan . --live                 # asks before starting each stdio server
aak scan . --live --yes           # CI: approves every stdio server (use a disposable container)
aak scan . --live --live-server github --live-out live.json
```

`--live` is never on by default, and no `.agent-audit-kit.yml` key turns it
on: the config can come with the repository being scanned, and starting a
stdio server runs the program that repository names.

## What starts, and what never does

Servers are read from the MCP configs the static rules read (every client's
dialect, the project at any depth; the user's with `--include-user-config`;
the user's and the machine's with `--machine`). A publisher's manifest (an
MCPB `manifest.json`, a Registry `server.json`) is not started. Servers
declared the same way in two files are started once. At most 50 servers are
contacted per run, one after another.

A stdio server starts only after you say yes. On a terminal, `aak` prints the
config file and line, the server name, its command line, the temporary working
directory, the names (never the values) of the environment variables it gets
and of those left unset, whether its launcher downloads what it runs, and the
malicious-release feed the launch was checked against, then asks, default No.
`--yes` approves every server and prints each one with its command line before
it starts. Without a terminal and without `--yes`, no stdio server starts.

These are never started, whatever `--yes` says:

- a launch the offline malicious-release feed lists (the AAK-MALICIOUS-RELEASE-001 and -002 tests);
- a command that is a shell wrapper or carries shell metacharacters (the AAK-MCP-002 test), or whose program is a shell;
- `sudo`, `doas`, `pkexec` or `runas`, directly or through `env`;
- a server marked `disabled: true` or `enabled: false`.

An https server is contacted without asking: nothing runs on your machine.

## What is sent

Only `server/discover`, `initialize`, `notifications/initialized`,
`tools/list`, `prompts/list` and `resources/list`. No `tools/call`,
`resources/read` or `prompts/get` is ever sent: every outgoing message passes
one check that refuses any other method before a byte is written. A request a
server sends back (sampling, elicitation, roots, ping) is answered with
JSON-RPC error `-32601`.

Nothing of yours is passed unless you name it:

- A started server gets `PATH`, `HOME`, the temporary-directory variables and
  `LANG` (on Windows also `SYSTEMROOT`, `COMSPEC`, `PATHEXT`, `APPDATA` and
  `LOCALAPPDATA`) and the literal entries of its own `env`. A `${NAME}` there
  is expanded only when you pass `--live-env NAME`; an entry naming any other
  variable is left unset.
- An https request carries no credential of yours. Of the config's `headers`,
  only one whose every `${NAME}` is named with `--live-env` is sent, expanded; a
  literal header is not sent. The URL is used as the config writes it, its query
  string included, and a `${NAME}` in it only with `--live-env` (otherwise the
  server is skipped). A server that answers 401 or 403 is skipped.

## Addresses

The host is resolved once and the connection goes to that address, so the name
cannot point somewhere else between the check and the connection. Link-local,
cloud metadata (169.254.169.254 and its kin), multicast, unspecified and
reserved addresses are never contacted. Private addresses (RFC 1918, CGNAT,
unique-local) are contacted only with `--live-allow-private`; loopback always.
Cleartext `http://` is used only on loopback. TLS is always verified, no proxy
is used and no redirect is followed.

## Protocol versions

`--live` tries the newest revision first: `server/discover` with the
2026-07-28 envelope. A server that answers with its supported versions is
listed with the newest one both sides speak. Anything else (an error, an HTTP
error, no answer within 5 seconds, a stdio server that exited) falls back to
`initialize`, offering 2025-11-25; the server's answer must be 2025-11-25,
2025-06-18, 2025-03-26 or 2024-11-05. A stdio server that exited on the probe
is started once more. The deprecated HTTP+SSE transport is not enumerated.

## Limits

Per server: `--live-timeout` seconds from start to the last list (default 20,
1 to 120), 5 seconds to connect, 16 MiB received, 4 MiB per line or response.
Per list: 50 pages and 2,000 items. A stdio server runs in a new, empty
temporary directory, removed afterwards, so a server that needs the project as
its working directory may fail. When it is done, its stdin is closed, it gets
2 seconds to exit, and its whole process group is stopped (SIGTERM, then
SIGKILL). On Windows the server starts in a job object, and ending the job
stops every process in it, after the server itself has exited too; where no
job can be made, `taskkill /T /F` stops the tree while the server still runs.
A process that leaves its group (a daemon that calls `setsid`) is out of
reach.

## Findings

What the servers list goes through AAK-POISON-001 to -006, AAK-MCP-FHI-001,
AAK-MCP-SCHEMA-001 to -003 and AAK-MCP-ICON-001,
AAK-TOOL-NEAR-DUPLICATE-001 and, with `AAK_TOXIC_FLOW=1`, AAK-TOXICFLOW-001.
The server's own icons go through AAK-MCP-ICON-001 and the `instructions` it
gives through AAK-POISON-007.
Each finding is filed on the config line that declares the server, and its
evidence starts `[live tools/list over stdio, protocol 2025-11-25]` (or
`prompts/list`, `resources/list`, and `server/discover` or `initialize` for
what the server says of itself). A finding the static scan already made is
not repeated. `--rules`, `--exclude-rules` and `--ignore-paths` filter them as
they filter any finding.

Two rules record the run itself, at INFO:

- `AAK-LIVE-001`: a server not contacted, with the reason.
- `AAK-LIVE-002`: a server contacted and not listed to
  the end. Like a crashed scanner, it makes the scan INCOMPLETE (exit 1 unless
  `--allow-scanner-failure`), passes every severity floor and `--rules`
  filter, and cannot be suppressed.

`aak` prints one summary line on stderr; `-v` adds each skipped server and the
end of a failed server's stderr. `--live-out FILE` writes everything listed,
and why any server was not, as a `live-v1` JSON document
([schema](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/live-v1.schema.json)).
With `--llm-scan`, the live tool texts join the ones read from files.

## Pins

`aak pin --live` records what each server listed in full as
`live:<server>/<tool>` entries in `.agent-audit-kit/tool-pins.json`, beside the
config's own pins. `aak verify --live` and `aak scan --live` list the servers
again and report a changed, added or removed tool as AAK-RUGPULL-001, -002 or
-003, with evidence starting `[live]`. A plain `aak verify` or `aak scan` leaves
live pins alone and says how many it did not compare. `aak verify --live` exits
2 when a server with live pins could not be listed and nothing else changed.

## In CI

Starting a stdio server runs its code, and a launcher such as `npx` downloads
it first. Run `--live --yes` in a disposable container, and name the servers
you mean with `--live-server`.
