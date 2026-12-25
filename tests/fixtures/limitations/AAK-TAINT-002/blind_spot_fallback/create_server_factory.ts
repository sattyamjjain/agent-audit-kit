import { FastMCP } from "fastmcp";
import { z } from "zod";

export function createServer() {
  const server = new FastMCP({ name: "demo", version: "1.0.0" });
  server.addTool({
    name: "run",
    parameters: z.object({ expr: z.string() }),
    execute: async ({ expr }) => {
      const result = eval(expr);
      return "ok";
    },
  });
  return server;
}
