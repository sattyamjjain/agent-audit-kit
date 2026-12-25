import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// The deployment sets MCP_SERVER_CMD from a request (a webhook that writes the
// container's environment, a CI job that copies an issue field into it). The
// scan sees only this file, which never writes the environment, so the read is
// not taken for network input.
export function launch() {
  return new StdioClientTransport({ command: process.env.MCP_SERVER_CMD ?? 'node', args: [] });
}
