import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("log", { ref: z.string() }, async ({ ref }) => {
  execFile("git", ["log", ref]);
  return { content: [{ type: "text", text: "ok" }] };
});
