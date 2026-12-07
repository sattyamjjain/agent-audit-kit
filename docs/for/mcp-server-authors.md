# For MCP server authors

You publish an MCP server and want its code, the config users copy, and its
published tool descriptions to pass a security review.

1. [Secure your MCP server](../guides/secure-your-mcp-server.md) takes one small server
   through scanning its code and config, pinning the launch line users copy, checking
   every push and publishing a badge anyone can verify.
2. [Tool-handler data flow](../taint.md) says how AAK follows a tool's arguments to a
   shell command, `eval`, a file path, a URL or a SQL query, per language, and
   [Taint analysis sources](../reference/taint.md) lists the entry points it treats
   as tool input. Python needs nothing extra; the `taint` extra adds data flow in
   the other languages.
3. [Pin and verify](../how-to/pin-and-verify.md) the launch and the tools, so a
   change after review shows up in CI.
4. [Live enumeration](../live.md) checks what your server returns from `tools/list`
   at run time, which is what an agent reads.

## Reference

- [MCP specification features](../coverage/mcp-spec-features.md): which parts of the
  current MCP specification the rules cover, and where they stop.
- [Per-rule pages](../rules/index.md), and [custom rules](../custom-rules.md) for a
  check of your own.
- The [score and badge](../explanation/scoring.md), and how the MCP Security Index
  grades differently.
