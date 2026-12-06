import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });
let pending = "";

function runPending() {
  exec(pending);
}

server.tool("run", { command: z.string() }, async ({ command }) => {
  pending = command;
  runPending();
  return { content: [{ type: "text", text: "ok" }] };
});
