// The TypeScript MCP client of tests/test_proxy_stdio_real_client.py.
//
// Usage: node client.mjs MODE ARGUMENT COMMAND [ARGS...]
//
// Starts COMMAND as a stdio MCP server through the official TypeScript SDK
// (@modelcontextprotocol/client, pinned in package.json), negotiates the
// protocol era in MODE ("legacy" or "auto"), lists the tools, calls echo with
// ARGUMENT and count with a progress callback, closes, and prints one JSON line
// of what it saw. Any failure exits non-zero with the error on stderr.

import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [mode, argument, command, ...args] = process.argv.slice(2);
if (!command) {
    console.error('usage: node client.mjs MODE ARGUMENT COMMAND [ARGS...]');
    process.exit(2);
}

const texts = (result) => (result.content ?? []).filter((block) => block.type === 'text').map((block) => block.text);

const transport = new StdioClientTransport({ command, args, env: { ...process.env }, stderr: 'inherit' });
const client = new Client({ name: 'aak-proxy-ts-test', version: '1.0.0' }, { versionNegotiation: { mode } });
await client.connect(transport);

const { tools } = await client.listTools();
const echoed = await client.callTool({ name: 'echo', arguments: { text: argument } });
const progress = [];
const counted = await client.callTool(
    { name: 'count', arguments: {} },
    { onprogress: (update) => progress.push(update.progress) }
);
await client.close();

process.stdout.write(
    JSON.stringify({
        tools: tools.map((tool) => tool.name).sort(),
        echoed: texts(echoed),
        echoError: Boolean(echoed.isError),
        counted: texts(counted),
        progress,
    }) + '\n'
);
