import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawnSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("status", { repo: z.string() }, async ({ repo }) => {
  const out = spawnSync("git", ["status", "--short"], { cwd: repo });
  return { content: [{ type: "text", text: String(out.stdout) }] };
});
