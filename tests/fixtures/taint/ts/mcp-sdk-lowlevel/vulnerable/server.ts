import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";
const server = new Server({ name: "notes", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name !== "notes") throw new Error(`unknown tool ${request.params.name}`);
  const input = request.params.arguments as Record<string, string>;
  const { command, code, file, url, title } = input;
  exec(command);
  const value = eval(code);
  await writeFile(path.join(ROOT, file), String(value));
  const page = await fetch(url);
  const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
  const summary = JSON.stringify({ status: page.status, rows });
  return { content: [{ type: "text", text: summary }] };
});
