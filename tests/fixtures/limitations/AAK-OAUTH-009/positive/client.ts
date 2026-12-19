import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

export const transport = new StreamableHTTPClientTransport(new URL("https://mcp.example.invalid/mcp"), {
  authProvider,
  skipIssuerMetadataValidation: true,
});
