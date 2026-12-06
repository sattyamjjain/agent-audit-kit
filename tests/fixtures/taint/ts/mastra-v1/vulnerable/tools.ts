import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";

export const notes = createTool({
  id: "notes",
  description: "Work with notes",
  inputSchema: z.object({ command: z.string(), code: z.string(), file: z.string(), url: z.string(), title: z.string() }),
  execute: async (inputData, context) => {
    const { command, code, file, url, title } = inputData;
    exec(command);
    const value = eval(code);
    await writeFile(path.join(ROOT, file), String(value));
    const page = await fetch(url);
    const rows = await db.query(`SELECT * FROM notes WHERE title = '${title}'`);
    const summary = JSON.stringify({ status: page.status, rows });
    return summary;
  },
});
