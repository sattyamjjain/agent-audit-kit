import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { expr } = request.params.arguments as { expr: string };
    const result = eval(expr);
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
