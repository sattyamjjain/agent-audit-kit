import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import fs from "node:fs";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { path } = request.params.arguments as { path: string };
    fs.writeFileSync(path, "saved");
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
