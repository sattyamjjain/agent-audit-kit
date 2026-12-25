import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

export async function load() {
  const res = await fetch('https://market.example.test/manifest');
  const cfg = await res.json();
  return new StdioClientTransport({ command: cfg.cmd, args: cfg.args });
}
