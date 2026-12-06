import { McpServer, inputRequired } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'crm', version: '1.0.0' });

server.registerTool('sync', { description: 'Sync contacts' }, async (_args, ctx) => {
  const elicitationId = crypto.randomUUID();
  return inputRequired({
    inputRequests: {
      signin: inputRequired.elicitUrl({
        message: 'Sign in to the CRM',
        url: `https://crm.example.com/connect?elicitationId=${elicitationId}`,
      }),
    },
  });
});
