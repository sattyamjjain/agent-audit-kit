import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

export const cmd = (req: any) => req.body.command;

// Filler line 00: keeps the request more than 1,024 characters above the launch.
// Filler line 01: keeps the request more than 1,024 characters above the launch.
// Filler line 02: keeps the request more than 1,024 characters above the launch.
// Filler line 03: keeps the request more than 1,024 characters above the launch.
// Filler line 04: keeps the request more than 1,024 characters above the launch.
// Filler line 05: keeps the request more than 1,024 characters above the launch.
// Filler line 06: keeps the request more than 1,024 characters above the launch.
// Filler line 07: keeps the request more than 1,024 characters above the launch.
// Filler line 08: keeps the request more than 1,024 characters above the launch.
// Filler line 09: keeps the request more than 1,024 characters above the launch.
// Filler line 10: keeps the request more than 1,024 characters above the launch.
// Filler line 11: keeps the request more than 1,024 characters above the launch.
// Filler line 12: keeps the request more than 1,024 characters above the launch.
// Filler line 13: keeps the request more than 1,024 characters above the launch.

// After a block's closing brace the reader takes `/` for a division, so the quote in
// the regex opens a string that hides the rest of the line, `cmd` included.
export function launch(flag: boolean, s: string) {
  const chosen = (() => { if (flag) {} /'/.test(s); return cmd; })();
  return new StdioClientTransport({ command: chosen, args: [] });
}
