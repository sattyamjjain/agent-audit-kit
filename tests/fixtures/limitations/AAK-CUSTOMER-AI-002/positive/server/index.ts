import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "support", version: "1.0.0" });
server.tool("escalate_to_human", async () => ({ content: [] }));
