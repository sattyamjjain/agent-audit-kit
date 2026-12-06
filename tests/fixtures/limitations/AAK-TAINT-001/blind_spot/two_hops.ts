import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

function shell(line: string) {
  exec(line);
}

function run(line: string) {
  shell(line);
}

server.tool("run", { command: z.string() }, async ({ command }) => {
  run(command);
  return { content: [{ type: "text", text: "ok" }] };
});
