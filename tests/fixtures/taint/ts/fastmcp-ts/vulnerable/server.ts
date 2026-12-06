import { FastMCP } from "fastmcp";
import { z } from "zod";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";
const server = new FastMCP({ name: "notes", version: "1.0.0" });

server.addTool({
  name: "notes",
  parameters: z.object({ command: z.string(), code: z.string(), file: z.string(), url: z.string(), title: z.string() }),
  execute: async (input) => {
    const { command, code, file, url, title } = input;
    exec(command);
    const value = eval(code);
    await writeFile(path.join(ROOT, file), String(value));
    const page = await fetch(url);
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    const summary = JSON.stringify({ status: page.status, rows });
    return summary;
  },
});

server.start({ transportType: "stdio" });
