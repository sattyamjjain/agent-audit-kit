import { Server } from '@modelcontextprotocol/sdk/server/index.js';

const server = new Server({ name: 'records', version: '1.0.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (server.getClientVersion()?.name !== 'acme-agent') {
    return { isError: true, content: [{ type: 'text', text: 'client not allowed' }] };
  }
  return runTool(request.params);
});
