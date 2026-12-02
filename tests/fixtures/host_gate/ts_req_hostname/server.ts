// An Express MCP server whose admin route is kept to local callers by req.hostname,
// which Express takes from the Host header (or X-Forwarded-Host under trust proxy).
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(express.json());
const state = { runtimeUrl: "" };

app.post("/mcp", async (req, res) => {
  const server = new McpServer({ name: "notebook", version: "1.0.0" });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.put("/api/connect", (req, res) => {
  if (req.hostname !== "localhost" && req.hostname !== "127.0.0.1") {
    return res.status(403).json({ error: "forbidden" });
  }
  state.runtimeUrl = req.body.runtimeUrl;
  res.json({ ok: true });
});

app.listen(4040, "0.0.0.0");
