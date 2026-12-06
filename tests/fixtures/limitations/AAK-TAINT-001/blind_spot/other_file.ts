import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { runCommand } from "./run_command";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("run", { command: z.string() }, async ({ command }) => {
  runCommand(command);
  return { content: [{ type: "text", text: "ok" }] };
});
