import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Without the tree-sitter extra the fallback reads the names bound in the
// 1,024 characters before the transport: `body` from the request, then
// `command` from `body`.
export function connect(req: any) {
  const body = req.body;
  const command = body.command;
  return new StdioClientTransport({ command, args: [] });
}
