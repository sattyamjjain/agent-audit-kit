import { Server } from "@modelcontextprotocol/server";
import { exec } from "node:child_process";

export function createServer() {
  const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler("tools/call", async (request) => {
    const { command } = request.params.arguments as { command: string };
    exec(command);
    return { content: [{ type: "text", text: "ok" }] };
  });
  return server;
}
