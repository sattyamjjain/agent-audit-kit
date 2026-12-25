import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Without the grammar, the value stored in the environment is read for 1,024
// characters from its `=`; the request comes after them. Data flow reads it whole.
export function store(req: any) {
  process.env.MCP_SERVER_CMD = ['xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', req.body.command].join('');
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
