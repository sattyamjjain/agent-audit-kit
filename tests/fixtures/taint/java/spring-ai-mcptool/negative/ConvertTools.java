package demo;

import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springaicommunity.mcp.annotation.McpTool;
import org.springaicommunity.mcp.annotation.McpToolParam;
import org.springaicommunity.mcp.context.McpSyncRequestContext;

public class ConvertTools {
    @McpTool(name = "session", description = "Write the session id to a log")
    public String session(McpSyncRequestContext context, @McpToolParam(description = "width") int width) throws Exception {
        Files.writeString(Paths.get("/var/log/sessions", context.sessionId()), "seen");
        return "ok";
    }

    @McpTool(name = "describe", description = "Name the tool that was called")
    public String describe(CallToolRequest request) throws Exception {
        String tool = request.name();
        return Files.readString(Paths.get("/srv/descriptions", tool + ".txt")); // fallback: AAK-TAINT-JVM-003
    }
}
