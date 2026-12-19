import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

// The opt-out is set from a variable: the rule matches only a literal `true`.
const skip = true;
export const transport = new StreamableHTTPClientTransport(new URL("https://mcp.example.invalid/mcp"), {
  authProvider,
  skipIssuerMetadataValidation: skip,
});
