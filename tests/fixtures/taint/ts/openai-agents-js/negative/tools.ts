import { tool } from "@openai/agents";
import { z } from "zod";
import { exec, execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

const ROOT = "/srv/notes";

export const notes = tool({
  name: "notes",
  description: "Work with notes",
  parameters: z.object({ command: z.string(), code: z.string(), file: z.string(), url: z.string(), title: z.string() }),
  async execute(input) {
    const { command, code, file, url, title } = input;
    execFile("git", ["log", command]);
    const value = eval(String(Number(code)));
    const full = path.join(ROOT, file);
    if (!full.startsWith(ROOT)) throw new Error("outside the notes directory");
    await writeFile(full, String(value));
    const page = await fetch(`https://api.example.com/notes/${encodeURIComponent(url)}`);
    const rows = await db.query("SELECT * FROM notes WHERE title = $1", [title]);
    const summary = JSON.stringify({ status: page.status, rows });
    return summary;
  },
});
