import { Server } from "@modelcontextprotocol/server";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler("tools/call", async (request) => {
    const { title } = request.params.arguments as { title: string };
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
