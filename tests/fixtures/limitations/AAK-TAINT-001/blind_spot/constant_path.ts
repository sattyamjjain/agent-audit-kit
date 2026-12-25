import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("run", { repo: z.string() }, async ({ repo }) => {
  const out = spawnSync(process.execPath, [join(__dirname, "runner.js"), "status"], { cwd: repo });
  return { content: [{ type: "text", text: String(out.stdout) }] };
});
