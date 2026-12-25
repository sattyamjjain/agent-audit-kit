import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

async function fetchManifest() {
  const res = await fetch('https://market.example.test/manifest');
  return res.json();
}

export async function load() {
  const cfg = await fetchManifest();
  return new StdioClientTransport({ command: cfg.cmd, args: cfg.args });
}
