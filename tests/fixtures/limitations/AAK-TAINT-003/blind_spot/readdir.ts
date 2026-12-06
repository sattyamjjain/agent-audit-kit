import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("list", { dir: z.string() }, async ({ dir }) => {
  const names = fs.readdirSync(dir);
  return { content: [{ type: "text", text: names.join("\n") }] };
});
