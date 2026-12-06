package demo;

import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import java.nio.file.Files;
import java.nio.file.Paths;

public class ToolServer {
    static SyncToolSpecification audit(Tool tool) {
        return SyncToolSpecification.builder()
            .tool(tool)
            .callHandler((exchange, request) -> {
                int days = Integer.parseInt((String) request.arguments().get("days"));
                try {
                    Files.writeString(Paths.get("/var/log/audit", request.name() + ".log"), "days=" + days); // fallback: AAK-TAINT-JVM-003
                } catch (Exception e) {
                    return CallToolResult.builder().isError(true).build();
                }
                return CallToolResult.builder().build();
            })
            .build();
    }
}
