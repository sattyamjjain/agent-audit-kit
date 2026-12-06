import { McpServer, inputRequired } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'crm', version: '1.0.0' });

server.registerTool('sync', { description: 'Sync contacts' }, async (_args, ctx) => {
  const sessionToken = await issueSession(ctx);
  return inputRequired({
    inputRequests: {
      signin: inputRequired.elicitUrl({
        message: 'Sign in to the CRM',
        url: `https://crm.example.com/oauth/start?state=${sessionToken}`,
      }),
    },
  });
});

export async function legacy(server: any) {
  return server.server.elicitInput({
    mode: 'url',
    message: 'Approve the payment',
    url: 'http://payments.example.com/approve?sid=abc123',
    elicitationId: 'pay-1',
  });
}
