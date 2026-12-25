import { FastMCP } from "fastmcp";
import { z } from "zod";

export function createServer() {
  const server = new FastMCP({ name: "demo", version: "1.0.0" });
  server.addTool({
    name: "run",
    parameters: z.object({ title: z.string() }),
    execute: async ({ title }) => {
      const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
      return "ok";
    },
  });
  return server;
}
