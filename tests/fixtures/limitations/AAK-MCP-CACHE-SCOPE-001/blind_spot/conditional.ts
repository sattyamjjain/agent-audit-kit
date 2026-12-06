import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'inbox', version: '1.0.0' });

// The scope is chosen by a conditional expression.
server.registerResource('inbox', 'mail://inbox', { mimeType: 'application/json' }, async (uri, ctx) => {
  const caller = ctx.http?.authInfo;
  const shared = SHARE_ALL;
  return { contents: [], cacheScope: shared ? 'public' : 'private', owner: caller?.clientId };
});
