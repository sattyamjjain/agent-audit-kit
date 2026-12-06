package demo;

import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;

public class MethodReference {
    static SyncToolSpecification spec(Tool tool) {
        return SyncToolSpecification.builder().tool(tool).callHandler(MethodReference::handle).build();
    }

    static CallToolResult handle(McpSyncServerExchange exchange, CallToolRequest request) throws Exception {
        Runtime.getRuntime().exec((String) request.arguments().get("command"));
        return CallToolResult.builder().build();
    }
}
