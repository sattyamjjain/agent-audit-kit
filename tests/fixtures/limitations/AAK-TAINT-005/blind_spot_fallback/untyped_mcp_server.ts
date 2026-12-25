import { z } from "zod";

export function registerTools(mcpServer) {
  mcpServer.registerTool("run", { description: "Run it", inputSchema: z.object({ title: z.string() }) }, async ({ title }) => {
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    return { content: [{ type: "text", text: "ok" }] };
  });
}
