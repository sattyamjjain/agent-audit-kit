# AAK-MCP-STDIO-CMD-INJ-002

**MCP `StdioClientTransport` built from network-controlled input (TypeScript)**

| Field | Value |
|---|---|
| Severity | CRITICAL |
| Category | `SUPPLY_CHAIN` |
| Shipped | v0.3.6 |
| Scanner | `agent_audit_kit/scanners/mcp_stdio_params.py` |
| CWE | CWE-78 + CWE-77 |
| Same metadata as | [AAK-MCP-STDIO-CMD-INJ-001](./AAK-MCP-STDIO-CMD-INJ-001.md) |

## What it catches

`new StdioClientTransport({ command, args })` from
`@modelcontextprotocol/sdk/client/stdio` whose `command` or `args`
derive from a network-controlled source: `req.body` (and the `query`,
`params` and `headers` members, and the `request`, `ctx` and `context`
forms), an awaited `fetch(...)` or `axios` call, `JSON.parse(...)`, or
a `process.env` variable the same file sets from one of those. An
environment variable read alone is not one: whoever deploys or runs the
program sets it, not a request.

`new StdioServerTransport()` is never judged: it reads and writes the
running process's own stdin and stdout and starts no process.

## Detection

With the `taint` extra (tree-sitter), data flow: the `command` and
`args` of each transport are followed through assignments,
destructuring, template strings and one helper return, up to six steps,
to a source in the same file.

Without it, a pattern reading, and the evidence ends
`[proximity heuristic ...]`: a transport is reported when a source is
written in its own `command` or `args`, or when they (or the one name
passed as its options) read a name bound from a source in the 1,024
characters before the call, directly or through names bound there
before it. Comments and the text of strings in that look-back are not
read, so a script written out as a string, or a source that never
reaches the transport, does not count.

On both paths a `process.env` read counts only in a file that writes
`process.env` from one of those sources; without the grammar the source
must be written in the value the file stores there.

## Remediation

```typescript
const ALLOWED: Record<string, string> = {
  "server-a": "/usr/bin/server-a",
  "server-b": "/usr/bin/server-b",
};

export function spawnFromName(name: string) {
  const cmd = ALLOWED[name];
  if (!cmd) throw new Error("not allowed");
  return new StdioClientTransport({ command: cmd, args: [] });
}
```
