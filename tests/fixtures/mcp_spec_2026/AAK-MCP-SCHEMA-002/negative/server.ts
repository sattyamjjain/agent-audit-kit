import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "weather", version: "1.0.0" });

server.registerTool("lookup", {
  description: "Looks up a city.",
  inputSchema: {
    type: "object",
    properties: { tenant: { type: "string", "x-mcp-header": "Tenant" } },
  },
}, async () => ({ content: [] }));
