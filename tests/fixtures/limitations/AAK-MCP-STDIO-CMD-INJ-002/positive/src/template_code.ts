import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// A property is not a variable, but a member of a request still carries it, and a
// name in a template's code is read as code.
export function launch(req: any) {
  const bin = req.query.bin;
  return new StdioClientTransport({ command: `${bin}/server`, args: [] });
}
