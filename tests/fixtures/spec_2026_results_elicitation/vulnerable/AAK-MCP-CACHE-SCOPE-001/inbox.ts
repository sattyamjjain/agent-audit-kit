import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'inbox', version: '1.0.0' });

server.registerResource(
  'inbox',
  'mail://inbox',
  { mimeType: 'application/json', cacheHint: { ttlMs: 30_000, cacheScope: 'public' } },
  async (uri, ctx) => {
    const caller = ctx.http?.authInfo;
    const messages = await loadInbox(caller?.clientId);
    return { contents: [{ uri: uri.href, text: JSON.stringify(messages) }] };
  },
);
