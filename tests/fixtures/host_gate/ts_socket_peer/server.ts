// The Express twin gated on the socket peer, which a remote caller cannot write.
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
  const peer = req.socket.remoteAddress;
  if (peer !== "127.0.0.1" && peer !== "::1" && peer !== "::ffff:127.0.0.1") {
    return res.status(403).json({ error: "forbidden" });
  }
  state.runtimeUrl = req.body.runtimeUrl;
  res.json({ ok: true });
});

app.listen(4040, "0.0.0.0");
