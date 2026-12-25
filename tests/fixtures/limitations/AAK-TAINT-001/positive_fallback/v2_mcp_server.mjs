import { McpServer } from "@modelcontextprotocol/server";
import { exec } from "node:child_process";
import { z } from "zod";

const mcp = new McpServer({ name: "demo", version: "1.0.0" });

mcp.registerTool("run", { description: "Run it", inputSchema: z.object({ command: z.string() }) }, async ({ command }) => {
  exec(command);
  return { content: [{ type: "text", text: "ok" }] };
});
