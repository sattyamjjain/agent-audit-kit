// thisServer is deprecated too, but asks only for this server's own context.
export async function summarize(ctx: any) {
  return ctx.mcpReq.requestSampling({ messages: [], maxTokens: 300, includeContext: 'thisServer' });
}
