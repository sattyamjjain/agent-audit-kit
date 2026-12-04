// The same client with the parser's http and file resolvers turned off, so only
// references inside the schema are followed.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import $RefParser from "@apidevtools/json-schema-ref-parser";

const LOCAL_ONLY = {
  resolve: { http: false, file: false },
};

export async function toolFunctions(client: Client) {
  const { tools } = await client.listTools();
  const out = [];
  for (const tool of tools) {
    const parameters = await $RefParser.dereference(structuredClone(tool.inputSchema), LOCAL_ONLY);
    out.push({ type: "function", function: { name: tool.name, description: tool.description, parameters } });
  }
  return out;
}
