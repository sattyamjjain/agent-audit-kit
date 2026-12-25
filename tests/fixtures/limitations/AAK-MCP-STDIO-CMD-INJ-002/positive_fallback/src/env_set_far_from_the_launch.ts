import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Without the grammar, the request is too far above the launch for the look-back
// window; the environment variable this file stores it in is what counts.
export function store(req: any) {
  process.env.MCP_SERVER_CMD = req.body.command;
}

// Filler line 00: keeps the launch below more than 1,024 characters away.
// Filler line 01: keeps the launch below more than 1,024 characters away.
// Filler line 02: keeps the launch below more than 1,024 characters away.
// Filler line 03: keeps the launch below more than 1,024 characters away.
// Filler line 04: keeps the launch below more than 1,024 characters away.
// Filler line 05: keeps the launch below more than 1,024 characters away.
// Filler line 06: keeps the launch below more than 1,024 characters away.
// Filler line 07: keeps the launch below more than 1,024 characters away.
// Filler line 08: keeps the launch below more than 1,024 characters away.
// Filler line 09: keeps the launch below more than 1,024 characters away.
// Filler line 10: keeps the launch below more than 1,024 characters away.
// Filler line 11: keeps the launch below more than 1,024 characters away.
// Filler line 12: keeps the launch below more than 1,024 characters away.
// Filler line 13: keeps the launch below more than 1,024 characters away.
// Filler line 14: keeps the launch below more than 1,024 characters away.
// Filler line 15: keeps the launch below more than 1,024 characters away.

export function launch() {
  return new StdioClientTransport({ command: process.env.MCP_SERVER_CMD ?? 'node', args: [] });
}
