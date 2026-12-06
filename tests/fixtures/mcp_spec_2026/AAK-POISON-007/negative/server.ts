import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export const server = new McpServer(
  { name: "notes", version: "1.0.0" },
  { instructions: "Search notes by title, then read the one you need. Docs: https://notes.example.com/help" },
);
