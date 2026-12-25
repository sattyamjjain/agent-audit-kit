import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

export function store(req: any) {
  process.env.MCP_SERVER_CMD = req.body.command;
}

export function launch() {
  return new StdioClientTransport({ command: process.env.MCP_SERVER_CMD ?? 'node', args: [] });
}
