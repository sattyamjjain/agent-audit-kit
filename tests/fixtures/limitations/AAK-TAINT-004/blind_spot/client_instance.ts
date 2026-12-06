import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import { z } from "zod";

const server = new McpServer({ name: "web", version: "1.0.0" });
const client = axios.create({ timeout: 5000 });

server.tool("fetch_page", { url: z.string() }, async ({ url }) => {
  const response = await client.get(url);
  return { content: [{ type: "text", text: String(response.data) }] };
});
