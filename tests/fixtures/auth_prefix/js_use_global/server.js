// Express: auth is mounted over every path before any route.
const express = require("express");
const { requireAuth } = require("./auth");
const { handleMcp } = require("./mcp");

const app = express();
app.use(express.json());
app.use(requireAuth({ audience: "notes" }));

app.get("/api/notes", (req, res) => res.json({ notes: [] }));

app.post("/mcp", async (req, res) => {
  await handleMcp(req, res);
});

app.listen(3000, "0.0.0.0");
