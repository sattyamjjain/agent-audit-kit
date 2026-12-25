import { exec } from "node:child_process";
import { z } from "zod";

export function registerTools(mcpServer) {
  mcpServer.registerTool("run", { description: "Run it", inputSchema: z.object({ command: z.string() }) }, async ({ command }) => {
    exec(command);
    return { content: [{ type: "text", text: "ok" }] };
  });
}
