import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { title } = request.params.arguments as { title: string };
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
