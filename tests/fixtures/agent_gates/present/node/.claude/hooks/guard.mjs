import fs from "node:fs";

try {
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  if (input.tool_input.command.includes("rm -rf")) process.exit(2);
} catch (error) {
  console.error(error);
  process.exit(2);
}
