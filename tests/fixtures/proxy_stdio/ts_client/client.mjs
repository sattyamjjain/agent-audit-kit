// The TypeScript MCP client of tests/test_proxy_stdio_real_client.py and
// tests/test_proxy_real_client.py.
//
// Usage: node client.mjs MODE ARGUMENT COMMAND [ARGS...]   (stdio)
//        node client.mjs MODE ARGUMENT --url URL            (Streamable HTTP)
//
// Starts COMMAND as a stdio MCP server, or connects to the Streamable HTTP
// endpoint URL, through the official TypeScript SDK (@modelcontextprotocol/client,
// pinned in package.json), negotiates the protocol era in MODE ("legacy" or
// "auto"), lists the tools, calls echo with ARGUMENT and count with a progress
// callback, ends an HTTP session the server opened (DELETE, as the SDK's
// terminateSession sends it), closes, and prints one JSON line of what it saw.
// Any failure exits non-zero with the error on stderr.

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [mode, argument, command, ...args] = process.argv.slice(2);
if (!command || (command === '--url' && args.length !== 1)) {
    console.error('usage: node client.mjs MODE ARGUMENT (COMMAND [ARGS...] | --url URL)');
    process.exit(2);
}

const texts = (result) => (result.content ?? []).filter((block) => block.type === 'text').map((block) => block.text);

const http = command === '--url';
const transport = http
    ? new StreamableHTTPClientTransport(new URL(args[0]))
    : new StdioClientTransport({ command, args, env: { ...process.env }, stderr: 'inherit' });
const client = new Client({ name: 'aak-proxy-ts-test', version: '1.0.0' }, { versionNegotiation: { mode } });
await client.connect(transport);

const { tools } = await client.listTools();
const echoed = await client.callTool({ name: 'echo', arguments: { text: argument } });
const progress = [];
const counted = await client.callTool(
    { name: 'count', arguments: {} },
    { onprogress: (update) => progress.push(update.progress) }
);
const session = http && transport.sessionId !== undefined;
if (session) {
    await transport.terminateSession();
}
await client.close();

process.stdout.write(
    JSON.stringify({
        tools: tools.map((tool) => tool.name).sort(),
        echoed: texts(echoed),
        echoError: Boolean(echoed.isError),
        counted: texts(counted),
        progress,
        session,
    }) + '\n'
);
