import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer(
  { name: 'inbox', version: '1.0.0' },
  { cacheHints: { 'tools/list': { ttlMs: 60_000, cacheScope: 'public' } } },
);

server.registerResource(
  'inbox',
  'mail://inbox',
  { mimeType: 'application/json', cacheHint: { ttlMs: 30_000, cacheScope: 'private' } },
  async (uri, ctx) => {
    const caller = ctx.http?.authInfo;
    const messages = await loadInbox(caller?.clientId);
    return { contents: [{ uri: uri.href, text: JSON.stringify(messages) }] };
  },
);

server.registerResource(
  'changelog',
  'docs://changelog',
  { mimeType: 'text/markdown', cacheHint: { ttlMs: 3_600_000, cacheScope: 'public' } },
  async (uri) => ({ contents: [{ uri: uri.href, text: CHANGELOG }] }),
);
