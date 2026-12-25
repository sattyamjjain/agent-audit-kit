import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawnSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("run", { command: z.string() }, async ({ command }) => {
  const argv = ["-c", command];
  const out = spawnSync("sh", argv);
  return { content: [{ type: "text", text: String(out.stdout) }] };
});
