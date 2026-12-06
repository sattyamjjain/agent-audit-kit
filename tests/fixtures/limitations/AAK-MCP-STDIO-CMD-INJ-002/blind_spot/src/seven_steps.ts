import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// The request value is seven assignments from the transport. With the
// tree-sitter extra the check follows six; without it, the proximity
// fallback looks back 1,024 characters, and the source sits further back.
export function connect(req: any) {
  const step1 = req.body.command;
  const step2 = step1;
  const step3 = step2;
  const step4 = step3;
  const step5 = step4;
  const step6 = step5;
  const step7 = step6;
  // filler line 00: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 01: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 02: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 03: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 04: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 05: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 06: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 07: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 08: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 09: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 10: keeps the request source past the fallback's 1,024-character look-back.
  // filler line 11: keeps the request source past the fallback's 1,024-character look-back.
  return new StdioClientTransport({ command: step7, args: [] });
}
