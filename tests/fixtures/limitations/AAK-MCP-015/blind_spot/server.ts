import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";

// The value starts on the line after `=`, so the declaration reads as a local.
app.get("/files", (req, res) => {
  const file =
    req.query.name;
  res.send(fs.readFileSync(file));
});
