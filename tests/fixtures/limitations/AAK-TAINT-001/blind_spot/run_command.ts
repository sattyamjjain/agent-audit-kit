import { exec } from "node:child_process";

export function runCommand(line: string) {
  exec(line);
}
