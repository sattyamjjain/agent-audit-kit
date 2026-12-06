import { McpServer } from '@modelcontextprotocol/server';

const server = new McpServer({ name: 'summaries', version: '1.0.0' });

server.registerTool('summarize', { description: 'Summarize text' }, async ({ text }, ctx) => {
  // includeContext is left out: it defaults to "none" (allServers is deprecated).
  const response = await ctx.mcpReq.requestSampling({
    messages: [{ role: 'user', content: { type: 'text', text: `Summarize: ${text}` } }],
    maxTokens: 300,
  });
  return { content: [{ type: 'text', text: JSON.stringify(response.content) }] };
});
