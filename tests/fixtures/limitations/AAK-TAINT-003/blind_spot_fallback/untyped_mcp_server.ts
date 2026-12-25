import fs from "node:fs";
import { z } from "zod";

export function registerTools(mcpServer) {
  mcpServer.registerTool("run", { description: "Run it", inputSchema: z.object({ path: z.string() }) }, async ({ path }) => {
    fs.writeFileSync(path, "saved");
    return { content: [{ type: "text", text: "ok" }] };
  });
}
