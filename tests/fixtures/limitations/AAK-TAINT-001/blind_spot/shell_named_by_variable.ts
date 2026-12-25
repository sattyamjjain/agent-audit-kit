import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawnSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("run", { command: z.string() }, async ({ command }) => {
  const shell = process.platform === "win32" ? "cmd.exe" : "sh";
  const flag = process.platform === "win32" ? "/c" : "-c";
  const out = spawnSync(shell, [flag, command]);
  spawnSync("env", ["sh", "-c", command]);
  return { content: [{ type: "text", text: String(out.stdout) }] };
});
