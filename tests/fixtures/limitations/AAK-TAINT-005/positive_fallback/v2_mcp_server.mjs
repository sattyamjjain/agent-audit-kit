import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

const mcp = new McpServer({ name: "demo", version: "1.0.0" });

mcp.registerTool("run", { description: "Run it", inputSchema: z.object({ title: z.string() }) }, async ({ title }) => {
  const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
  return { content: [{ type: "text", text: "ok" }] };
});
