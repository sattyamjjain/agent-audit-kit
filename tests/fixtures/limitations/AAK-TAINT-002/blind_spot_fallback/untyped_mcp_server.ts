import { z } from "zod";

export function registerTools(mcpServer) {
  mcpServer.registerTool("run", { description: "Run it", inputSchema: z.object({ expr: z.string() }) }, async ({ expr }) => {
    const result = eval(expr);
    return { content: [{ type: "text", text: "ok" }] };
  });
}
