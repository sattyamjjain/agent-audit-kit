import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'billing', version: '1.0.0' });

server.registerTool('plan', { description: 'Pick a plan' }, async (_args, ctx) => {
  const result = await ctx.mcpReq.elicitInput({
    mode: 'form',
    message: 'Which plan?',
    requestedSchema: {
      type: 'object',
      properties: {
        plan: { type: 'string', enum: ['free', 'pro'] },
        maxTokens: { type: 'integer', title: 'Monthly token budget' },
      },
      required: ['plan'],
    },
  });
  return { content: [{ type: 'text', text: result.action }] };
});
