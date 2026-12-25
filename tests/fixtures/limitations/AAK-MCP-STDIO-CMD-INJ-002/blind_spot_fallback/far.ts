import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// The name is bound from the request more than 1,024 characters before the
// transport, past the fallback's look-back; the data-flow path reads it.
export function connect(req: any) {
  const command = req.body.command;
  // filler line 00: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 01: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 02: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 03: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 04: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 05: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 06: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 07: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 08: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 09: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 10: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 11: keeps the binding past the fallback's 1,024-character look-back.
  // filler line 12: keeps the binding past the fallback's 1,024-character look-back.
  return new StdioClientTransport({ command, args: [] });
}
