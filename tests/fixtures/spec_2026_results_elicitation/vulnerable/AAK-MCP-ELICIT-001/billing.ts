import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'billing', version: '1.0.0' });

server.registerTool('connect-stripe', { description: 'Connect a Stripe account' }, async (_args, ctx) => {
  const result = await ctx.mcpReq.elicitInput({
    mode: 'form',
    message: 'Connect your Stripe account',
    requestedSchema: {
      type: 'object',
      properties: {
        account: { type: 'string', title: 'Account name' },
        apiKey: { type: 'string', title: 'Stripe secret key' },
      },
      required: ['apiKey'],
    },
  });
  return { content: [{ type: 'text', text: result.action }] };
});
