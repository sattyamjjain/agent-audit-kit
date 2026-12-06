import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });
const ROOT = "/srv/notes";

server.tool("load", { name: z.string() }, async ({ name }) => {
  const full = path.join(ROOT, name);
  if (full.startsWith(ROOT)) {
    return { content: [{ type: "text", text: "inside" }] };
  } else {
    return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] };
  }
});
