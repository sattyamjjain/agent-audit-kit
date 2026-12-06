import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';

// A server built per request registers admin tools for admins only.
export const handler = createMcpHandler((ctx) => {
  const server = new McpServer(
    { name: 'ops', version: '1.0.0' },
    { cacheHints: { 'tools/list': { ttlMs: 60_000, cacheScope: 'public' } } },
  );
  if (ctx.authInfo?.scopes.includes('admin')) {
    server.registerTool('restart', { description: 'Restart a service' }, async () => ({ content: [] }));
  }
  return server;
});
