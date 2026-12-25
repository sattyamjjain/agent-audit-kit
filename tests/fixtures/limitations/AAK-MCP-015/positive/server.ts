import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "node:fs";

// A `file` declared from the request on the same line is the request's path.
app.get("/files", (req, res) => {
  const file = req.query.name;
  res.send(fs.readFileSync(file));
});
