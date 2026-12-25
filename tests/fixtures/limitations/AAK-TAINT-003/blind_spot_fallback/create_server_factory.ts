import { FastMCP } from "fastmcp";
import fs from "node:fs";
import { z } from "zod";

export function createServer() {
  const server = new FastMCP({ name: "demo", version: "1.0.0" });
  server.addTool({
    name: "run",
    parameters: z.object({ path: z.string() }),
    execute: async ({ path }) => {
      fs.writeFileSync(path, "saved");
      return "ok";
    },
  });
  return server;
}
