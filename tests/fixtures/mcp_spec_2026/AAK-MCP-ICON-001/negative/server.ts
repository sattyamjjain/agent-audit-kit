import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "weather", version: "1.0.0" });

server.registerTool("lookup", {
  description: "Looks up a city.",
  inputSchema: { type: "object" },
  icons: [{ src: "data:image/png;base64,iVBORw0KGgo=" }, { src: "icons/lookup.png" }],
}, async () => ({ content: [] }));
