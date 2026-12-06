import { Server } from '@modelcontextprotocol/sdk/server/index.js';

const server = new Server({ name: 'records', version: '1.0.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
  const client = server.getClientVersion();
  console.error(`tools/call from ${client?.name} ${client?.version}`);
  if (!extra.authInfo?.scopes.includes('records:delete')) {
    return { isError: true, content: [{ type: 'text', text: 'missing scope' }] };
  }
  return runTool(request.params);
});
