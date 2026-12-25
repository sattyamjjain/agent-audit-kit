import { Server } from "@modelcontextprotocol/server";
import fs from "node:fs";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler("tools/call", async (request) => {
    const { path } = request.params.arguments as { path: string };
    fs.writeFileSync(path, "saved");
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
