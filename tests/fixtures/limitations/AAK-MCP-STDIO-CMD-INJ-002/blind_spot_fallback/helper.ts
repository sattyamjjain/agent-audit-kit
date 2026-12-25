import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// The request value reaches the transport through a function's return, which
// the fallback does not follow; the data-flow path follows one such return.
function pickCommand(req: any) {
  return req.body.command;
}

export function connect(req: any) {
  return new StdioClientTransport({ command: pickCommand(req), args: [] });
}
