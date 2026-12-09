# MCP proxy (`aak proxy`)

`aak proxy` sits between an MCP client and one MCP server, over the Streamable
HTTP transport (`--target`) or over stdio (`--stdio`). It forwards every message
unchanged, writes a log line for each JSON-RPC message, and checks the tool
lists the server returns for poisoned descriptions. It never blocks or rewrites
a message, so it shows you what a client and a server say to each other without
changing what they do.

```bash
# The server listens on http://127.0.0.1:3000/mcp
aak proxy --target http://127.0.0.1:3000/mcp
# aak proxy listening on http://127.0.0.1:8765/
#   forwarding to http://127.0.0.1:3000/mcp
#   event log: ~/.agent-audit-kit/proxy/20261206T091500-8765.jsonl
```

Point the client at `http://127.0.0.1:8765/mcp` instead of the server. Any path
on the proxy goes to the `--target` URL, except `/.well-known/...`, which goes
to the same path on the target's origin so OAuth discovery still works, and
`/.aak-proxy/health`, which the proxy answers itself. Stop it
with Ctrl+C, or run `aak kill` from another shell.

Two independent MCP client implementations pass the real-client tests, each
session run through the proxy and directly against the same server, with the
same results both ways: the official MCP Python SDK 2.x client and the official
TypeScript SDK client (`@modelcontextprotocol/client` 2.4.0, pinned in
`tests/fixtures/proxy_stdio/ts_client/`). Each runs in both of its protocol
modes (`initialize`, and 2026-07-28 with `server/discover`), over HTTP against
the four server shapes the MCP Python SDK 2.x server offers (event-stream or
JSON answers, with or without sessions) and over stdio against that SDK's stdio
server. CI runs both clients on every pull request. Other clients and servers
are untested.

## stdio servers

Put `aak proxy --stdio --` in front of the server's command where the client
starts it. In a client config that reads `"command": "node", "args":
["server.js"]`, that becomes `"command": "aak"` with `"args": ["proxy",
"--stdio", "--name", "notes", "--", "node", "server.js"]`. Proxy options go
before the command; everything from the command on is the server's.

The proxy starts the command itself, without a shell, in a process group of its
own, with the proxy's environment and working directory. It takes the command
only from its own command line and reads no config file, so it asks no consent:
you wrote the command. It then relays bytes: what the client writes goes to the
server's stdin and what the server writes to stdout goes back, each chunk as it
arrives and unchanged (CRs, invalid UTF-8, lines of any length, a last line with
no newline). The server's stderr is the proxy's stderr. The proxy writes nothing
to stdout; its own notes go to stderr.

Each chunk is read just before it is passed on: lines are split and parsed as
JSON-RPC messages and logged as over HTTP, so a response always finds its
request's method, in either direction. A line over 4 MiB is relayed whole and
logged as `not-inspected`.

Lifetime follows the server's:

- When the client closes the proxy's stdin, the proxy closes the server's, which
  is where MCP's stdio shutdown starts.
- SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGUSR1 and SIGUSR2 sent to the proxy go to
  the server's process group. A server still running 1 second after a SIGTERM is
  killed with its group, since the client's next step would be a SIGKILL the
  proxy could not pass on.
- When the server exits, the proxy stops anything left in its group and exits
  with the server's exit code, or 128 + N when signal N ended it; 127 when the
  command was not found and 126 when it could not be run.
- When the client stops reading, the proxy closes the server's stdout, so the
  server's next write fails as it would have.

A proxy killed with SIGKILL passes nothing on: the server sees its stdin close
and its stdout break, and a server that ignores both keeps running. A process
that leaves the server's group (a daemon that calls `setsid`) is not stopped.
On Windows, SIGINT and SIGBREAK reach the server as a Ctrl+Break to its group and other
signals end its process tree; no test covers that path yet.

A stdio proxy writes no pid file and opens no port, so `aak kill` and the health
endpoint stay HTTP-only: an MCP client starts one proxy per server and stops it
as it would stop the server.

## What passes through

The request goes upstream with its method, headers and body as the client sent
them, less what any HTTP proxy must change: the hop-by-hop headers
(`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, `TE`, `Trailer`,
`Proxy-*`, and any header `Connection` names) stop at the proxy, `Host` names
the target, and a chunked request body goes upstream with a `Content-Length`.
`Authorization`, cookies and API-key headers reach the server; they never reach
the log.

The response comes back with the upstream's status code, reason, headers and
body. The proxy sends each piece of the body as it arrives, so a
`text/event-stream` answer reaches the client event by event and a long-lived
stream (the GET stream, a 2026-07-28 `subscriptions/listen`) stays open as long
as the server keeps it open. The proxy notices a client that leaves such a
stream only when the server next writes to it (the `end` line says
`client-disconnected`) or when `--idle-timeout` passes with nothing sent; until
then it keeps the upstream stream open.

Protocol revisions:

| Revision | What the proxy sees |
|---|---|
| 2025-03-26 to 2025-11-25 | `initialize`, `Mcp-Session-Id` (logged as a digest), the GET stream, DELETE to end a session |
| 2026-07-28 | `server/discover`, `params._meta` on every request, `Mcp-Method` and `Mcp-Name` headers, no sessions |
| anything newer | forwarded the same way, and judged by what it carries |

## The event log

One JSON object per line, in `~/.agent-audit-kit/proxy/<UTC time>-<port>.jsonl`
(`<UTC time>-stdio-<pid>.jsonl` for a stdio proxy) unless `--log` names another
file. The file is created mode 0600 in a 0700 directory, and a log path that is
a symlink is refused. Every line has `ts` and `event`; the lines of one HTTP
exchange share an `exchange` number. A stdio log has the same `message`,
`inspect`, `not-inspected` and `reader-error` lines, without `exchange`.

| `event` | When | Fields |
|---|---|---|
| `start`, `stop` | the proxy starts and stops | target (query string hidden) and port, or for stdio the server name, program file name and argument count (never the arguments); pid, version, settings |
| `request` | a request arrives | method, path, bytes, the logged headers |
| `message` | each JSON-RPC message, in either direction | see below |
| `response` | the upstream's status line arrives | status, contentType, session digest, contentEncoding |
| `end` | the exchange is over | outcome (`complete`, `client-disconnected`, `upstream-idle-timeout`, `upstream-error`), bytes, durationMs, error |
| `inspect` | a `tools/list` result has a poisoned tool | rule, severity, title, tool, evidence, server |
| `header-mismatch` | `Mcp-Method`, `Mcp-Name` or `MCP-Protocol-Version` disagrees with the body, or a 2026-07-28 request lacks one | id, method, problems |
| `server-accepted-header-mismatch` | the server answered such a request with a result | id, method |
| `not-inspected` | a body the proxy forwarded but could not read | reason (compressed with something other than gzip or deflate, over the size cap, cut off mid-event) |
| `refused` | the proxy turned a request away (below) | method, path, status, reason |
| `client-error`, `reader-error`, `proxy-error` | something failed; forwarding went on where it could | stage, error |
| `server-started`, `spawn-failed` | stdio: the command started, or could not | serverPid; error, exitStatus |
| `client-eof`, `server-stdin-closed`, `client-stdout-closed` | stdio: one side closed a pipe | droppedBytes, error |
| `signal`, `killed` | stdio: a signal passed on; the group killed after SIGTERM | signal, reason |
| `exit` | stdio: the server exited | returnCode, exitStatus, signal |

A `message` line holds the message's kind (request, notification, result, error,
invalid), id and method (a response carries its request's method), its size,
and:

- `tools/call` and `prompts/get`: the tool or prompt name and the argument keys,
  never their values;
- a result: `isError`, `resultType`, how many content items, and for `tools/list`
  the tool names;
- an error: its code, never its message, which can echo an argument;
- `initialize` and 2026-07-28 requests: the protocol version and the client or
  server name and version.

Only five header values are written: `Mcp-Method`, `Mcp-Name`,
`MCP-Protocol-Version`, `Content-Type` and `Accept`. The session id appears as
`sha256:` and 8 hex digits, enough to follow a session but not to resume it.
`Mcp-Param-*` headers, which repeat tool arguments, are not written.

`--log-bodies` writes each message in full as well. The log then holds every
argument, result and token that passes through the proxy, and the proxy says so
when it starts. Leave it off unless you need the bodies and can protect the file.

## What it checks

A `tools/list` result goes through the same code `aak scan` runs on the tools a
config lists inline (`tool_poisoning.check_server_tools`): AAK-POISON-001 to
-006, on the server name, each tool name, each description, and each input
schema and parameter description. Each finding is an `inspect` line naming the
tool. `--no-inspect` turns this off; messages are still logged.

On 2026-07-28 the routing headers must repeat the body: `Mcp-Method` the method,
`Mcp-Name` the tool or prompt name (`params.name`) or the resource URI
(`params.uri`). A disagreement is a `header-mismatch` line, and a server that
answers that request with a result anyway gets a
`server-accepted-header-mismatch` line: a gateway that routes on the header and
a server that acts on the body would disagree about which tool ran. Values sent
as `=?base64?...?=` are decoded before they are compared.

## What it refuses

The proxy turns a request away only in these cases, all about the proxy itself.

| Status | When |
|---|---|
| 421 | the `Host` header is not `127.0.0.1:PORT` or `localhost:PORT` of this proxy (a DNS-rebinding page) |
| 403 | an `Origin` header that is not a loopback page |
| 413 | a request body over 4 MiB |
| 503 | more than 64 requests at once |
| 502 | the upstream did not answer (the reason is in the body and the log) |

The proxy listens on 127.0.0.1 only. It waits 10 seconds for the upstream to
accept a connection and closes a response whose upstream sends nothing for
`--idle-timeout` seconds (300 by default, 0 waits forever); the event log records
that as `upstream-idle-timeout`. HTTPS targets get the default certificate
checks; for a private CA, point `SSL_CERT_FILE` at its certificate.

## Stopping it

These are the HTTP proxy's; a stdio proxy stops with its server (above).
`aak proxy --target` records its PID and port in `~/.agent-audit-kit/proxy.pid`. `aak kill`
asks the process on that port for its PID (`GET /.aak-proxy/health`) and sends
SIGTERM only when it matches the record. When nothing answers, or a different
process does, it removes the stale file and sends nothing.

## Not covered yet

- The HTTP+SSE transport of 2024-11-05, and WebSocket.
- `Mcp-Param-*` headers checked against the tool's input schema.
- More than one target per proxy: run one proxy per server.
