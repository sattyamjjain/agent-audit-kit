// Express: an inline middleware that checks the bearer token only under /api.
import express from "express";
import { verifyToken } from "./tokens";
import { runAgent } from "./agent";

const app = express();
app.use(express.json());

app.use((req, res, next) => {
  if (req.path.startsWith("/api")) {
    if (!verifyToken(req.headers.authorization)) {
      return res.status(401).json({ error: "unauthorized" });
    }
  }
  next();
});

app.get("/api/history", (req, res) => res.json({ runs: [] }));

app.post("/run", async (req, res) => {
  res.json(await runAgent(req.body.prompt));
});

app.listen(8080);
