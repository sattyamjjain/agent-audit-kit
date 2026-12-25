import { McpServer } from "@modelcontextprotocol/server";
import fs from "node:fs";
import { z } from "zod";

const mcp = new McpServer({ name: "demo", version: "1.0.0" });

mcp.registerTool("run", { description: "Run it", inputSchema: z.object({ path: z.string() }) }, async ({ path }) => {
  fs.writeFileSync(path, "saved");
  return { content: [{ type: "text", text: "ok" }] };
});
