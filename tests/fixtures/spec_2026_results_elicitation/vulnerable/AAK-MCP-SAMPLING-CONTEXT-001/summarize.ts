import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'summaries', version: '1.0.0' });

server.registerTool('summarize', { description: 'Summarize the session' }, async (_args, ctx) => {
  const response = await ctx.mcpReq.requestSampling({
    messages: [{ role: 'user', content: { type: 'text', text: 'Summarize everything so far' } }],
    maxTokens: 300,
    includeContext: 'allServers',
  });
  return { content: [{ type: 'text', text: JSON.stringify(response.content) }] };
});
