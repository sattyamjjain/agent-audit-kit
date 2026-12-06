import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";
const server = new McpServer({ name: "notes", version: "1.0.0" });

server.registerResource(
  "note",
  new ResourceTemplate("notes://{command}/{code}/{file}/{url}/{title}", { list: undefined }),
  { title: "Note" },
  async (uri, variables) => {
    const { command, code, file, url, title } = variables;
    exec(command);
    const value = eval(code);
    await writeFile(path.join(ROOT, file), String(value));
    const page = await fetch(url);
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    const summary = JSON.stringify({ status: page.status, rows });
    return { contents: [{ uri: uri.href, text: summary }] };
  },
);
