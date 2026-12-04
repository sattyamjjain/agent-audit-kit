// An MCP client that turns a server's tools into function definitions for its
// model, dereferencing each input schema with json-schema-ref-parser's defaults.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import $RefParser from "@apidevtools/json-schema-ref-parser";

export async function toolFunctions(client: Client) {
  const { tools } = await client.listTools();
  const out = [];
  for (const tool of tools) {
    const parameters = await $RefParser.dereference(structuredClone(tool.inputSchema));
    out.push({ type: "function", function: { name: tool.name, description: tool.description, parameters } });
  }
  return out;
}
