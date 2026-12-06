package demo;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

public class ToolServer {
    static SyncToolSpecification shell(Tool tool) {
        return SyncToolSpecification.builder()
            .tool(tool)
            .callHandler((exchange, request) -> {
                String command = (String) request.arguments().get("command");
                Runtime.getRuntime().exec(command); // expect: AAK-TAINT-JVM-001 fallback: AAK-TAINT-JVM-001
                return CallToolResult.builder().build();
            })
            .build();
    }

    static McpServerFeatures.SyncToolSpecification remove(Tool tool) {
        return new McpServerFeatures.SyncToolSpecification(tool, (exchange, arguments) -> {
            String path = (String) arguments.get("path");
            try {
                Files.delete(Paths.get(path)); // expect: AAK-TAINT-JVM-003 fallback: AAK-TAINT-JVM-003
            } catch (Exception e) {
                return new CallToolResult(List.of(), true);
            }
            return new CallToolResult(List.of(), false);
        });
    }
}
