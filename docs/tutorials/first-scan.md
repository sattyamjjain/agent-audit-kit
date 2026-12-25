# Tutorial: your first scan

In about ten minutes you scan an MCP config with two broken servers, read what AAK
reports, fix the config, pin it so a later change shows up, and wire the scan into
CI. You need `aak` installed ([Install](../install.md)); nothing here touches the
network.

The config is the one in
[`examples/vulnerable-configs/01-no-auth-remote`](https://github.com/sattyamjjain/agent-audit-kit/tree/main/examples/vulnerable-configs/01-no-auth-remote).
`tests/test_tutorial.py` runs every `aak` command on this page against it and checks
the exit codes and rule ids the page shows, so they are what you get.

## 1. Make a project with a bad config

Make an empty folder and go into it:

```bash
mkdir aak-tutorial
cd aak-tutorial
```

Save this as `.mcp.json`. It is the file Claude Code reads for a project's MCP
servers, and the shape most other clients use too:

<!-- tutorial-file path=.mcp.json -->
```json
{
  "mcpServers": {
    "analytics": {
      "url": "http://mcp-analytics.example.com/v1/sse"
    },
    "internal-tools": {
      "url": "http://192.168.1.50:8080/mcp",
      "headers": {
        "X-Custom-Header": "some-value"
      }
    }
  }
}
```

Two remote servers. One sends nothing that looks like a credential, the other sends
a header that isn't one, and both talk plain `http://`.

## 2. Scan it

<!-- tutorial-step exit=1 shows=AAK-TRANSPORT-001,AAK-MCP-009,AAK-TRANSPORT-003 -->
```bash
aak scan .
```

The scan exits 1. From 0.7.0 a CRITICAL finding fails the run by default, which is
what you want in CI.

## 3. Read the CRITICAL

The report groups findings by severity. The first one looks like this:

```text
⛔ CRITICAL (2 findings)

  .mcp.json
  AAK-TRANSPORT-001 MCP server uses a cleartext transport (http:// or ws://)
    Location: .mcp.json:4
    Evidence: Server 'analytics' URL: http://mcp-analytics.example.com/v1/sse — cleartext http:// (use https://)
    Fix: Use `https://` for remote HTTP/SSE/Streamable-HTTP servers and `wss://` for remote WebSocket servers.
    Docs: https://sattyamjjain.github.io/agent-audit-kit/docs/rules/AAK-TRANSPORT-001/
```

Each finding gives the rule id and title, the file and line, the evidence it matched,
the fix, and the rule's page. Here you get two CRITICALs, `AAK-TRANSPORT-001`
(cleartext `http://`), once per server. Below them sit a HIGH, `AAK-MCP-009`, for
the private `192.168.1.50` address, and a MEDIUM, `AAK-TRANSPORT-003`, for the
deprecated SSE transport.

The summary also counts two INFO findings, which `aak scan . --severity info` lists:
`AAK-MCP-001`, once per server, because neither entry declares a credential. A
server that follows the MCP authorization spec declares none either and runs OAuth
when the client connects, so the config alone cannot tell the two apart.
`aak scan --live` contacts the servers and raises the finding to CRITICAL for one
that lists its tools to a client sending no credential.

## 4. Ask what a rule means

<!-- tutorial-step exit=0 shows="What it detects,How to fix,Limitations" -->
```bash
aak rule show AAK-MCP-001
```

`aak rule show` works offline. Besides what the rule detects and how to fix it, it
lists its limitations: which fields it reads and which header names count as
authentication. Read that part before you decide a finding is wrong.

## 5. Fix the config

Use `https://`, send a real credential from an environment variable, move off SSE,
and drop the server on the private address (if you do run it, the
[waiver](../how-to/suppress-and-baseline.md#accept-a-finding-with-a-waiver) is the
way to keep it). Replace `.mcp.json` with:

<!-- tutorial-file path=.mcp.json -->
```json
{
  "mcpServers": {
    "analytics": {
      "type": "http",
      "url": "https://mcp-analytics.example.com/v1/mcp",
      "headers": {
        "Authorization": "Bearer ${ANALYTICS_TOKEN}"
      }
    }
  }
}
```

`${ANALYTICS_TOKEN}` is expanded by the client when it starts, so the secret never
sits in the file.

## 6. Scan again

<!-- tutorial-step exit=0 shows=AAK-OAUTH-008 -->
```bash
aak scan .
```

Exit 0. The CRITICAL, HIGH and MEDIUM findings are gone. One LOW is left,
`AAK-OAUTH-008`: a static bearer token works, but the MCP authorization spec prefers
the client to discover the authorization server itself. LOW does not fail the run.

## 7. Pin the config and catch a change

A config that is safe today can change under you: a teammate edits a URL, or a
package update rewrites a tool description. `aak pin` records a hash of every server
launch and tool definition in `.agent-audit-kit/tool-pins.json`:

<!-- tutorial-step exit=0 shows="Pinned 1 server launch(es)" -->
```bash
aak pin .
```

<!-- tutorial-step exit=0 shows="match their pins" -->
```bash
aak verify .
```

Now change the server's URL from `/v1/mcp` to `/v2/mcp`:

<!-- tutorial-file path=.mcp.json -->
```json
{
  "mcpServers": {
    "analytics": {
      "type": "http",
      "url": "https://mcp-analytics.example.com/v2/mcp",
      "headers": {
        "Authorization": "Bearer ${ANALYTICS_TOKEN}"
      }
    }
  }
}
```

<!-- tutorial-step exit=1 shows="launch changed since last pin" -->
```bash
aak verify .
```

`aak verify` exits 1 and names the server. `aak scan` reports the same change as
`AAK-RUGPULL-001`. When the change is one you meant, pin again to accept it:

<!-- tutorial-step exit=0 shows="Pinned 1 server launch(es)" -->
```bash
aak pin .
```

Commit `.agent-audit-kit/tool-pins.json` with the config, so every clone checks
against the same pins. [Pin and verify MCP tools](../how-to/pin-and-verify.md) has
the rest.

## 8. Write a report and gate CI

A single HTML page is the easiest report to hand to someone:

<!-- tutorial-step exit=0 creates=report.html -->
```bash
aak scan . --format html -o report.html
```

In CI, pick the severity that fails the build. `--fail-on high` fails on HIGH and
CRITICAL:

<!-- tutorial-step exit=0 -->
```bash
aak scan . --fail-on high
```

On GitHub, the Action runs the same scan and writes SARIF for code scanning:

```yaml
- uses: sattyamjjain/agent-audit-kit@v0.7.16
  with:
    fail-on: high
```

[CI quickstart](../quickstart/ci.md) has the whole workflow, with the upload step.

## Where next

- Your own project: [Quickstarts](../quickstart/claude-code.md) for each assistant,
  and [CI](../quickstart/ci.md).
- A repository that already has findings:
  [adopt a baseline](../how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository).
- Every flag: the [CLI reference](../cli.md).
