import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("run_sql", { statement: z.string() }, async ({ statement }) => {
  const rows = await db.query(statement);
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});
