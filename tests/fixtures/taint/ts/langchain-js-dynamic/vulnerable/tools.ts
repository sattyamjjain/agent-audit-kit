import { DynamicStructuredTool } from "@langchain/core/tools";
import { z } from "zod";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";

export const notes = new DynamicStructuredTool({
  name: "notes",
  description: "Work with notes",
  schema: z.object({ command: z.string(), code: z.string(), file: z.string(), url: z.string(), title: z.string() }),
  func: async (input) => {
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
