import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

class Calculator {
  private expression = "";

  constructor(server: McpServer) {
    server.tool("calc", { expression: z.string() }, async ({ expression }) => {
      this.expression = expression;
      return { content: [{ type: "text", text: String(this.evaluate()) }] };
    });
  }

  evaluate() {
    return eval(this.expression);
  }
}

new Calculator(new McpServer({ name: "demo", version: "1.0.0" }));
