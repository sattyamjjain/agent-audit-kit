// Express: auth is mounted over /api, and the MCP endpoint is registered outside it.
const express = require("express");
const { requireAuth } = require("./auth");
const { handleMcp } = require("./mcp");

const app = express();
app.use(express.json());
app.use("/api", requireAuth({ audience: "notes" }));

app.get("/api/notes", (req, res) => res.json({ notes: [] }));

app.post("/mcp", async (req, res) => {
  await handleMcp(req, res);
});

app.listen(3000, "0.0.0.0");
