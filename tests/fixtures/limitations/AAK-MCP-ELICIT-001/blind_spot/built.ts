import { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { zodToJsonSchema } from 'zod-to-json-schema';

const server = new McpServer({ name: 'billing', version: '1.0.0' });

// The schema is built by a helper call, not written as a literal.
server.registerTool('connect-stripe', { description: 'Connect Stripe' }, async (_args, ctx) => {
  const result = await ctx.mcpReq.elicitInput({
    mode: 'form',
    message: 'Connect your Stripe account',
    requestedSchema: zodToJsonSchema(z.object({ apiKey: z.string() })),
  });
  return { content: [{ type: 'text', text: result.action }] };
});
