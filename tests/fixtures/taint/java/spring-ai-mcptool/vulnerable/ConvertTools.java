package demo;

import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.springaicommunity.mcp.annotation.McpTool;
import org.springaicommunity.mcp.annotation.McpToolParam;
import org.springaicommunity.mcp.context.McpSyncRequestContext;

public class ConvertTools {
    private final HttpClient client = HttpClient.newHttpClient();

    @McpTool(name = "convert", description = "Convert an image")
    public String convert(McpSyncRequestContext context, @McpToolParam(description = "file") String file) throws Exception {
        context.info("converting");
        return runConverter(file);
    }

    private String runConverter(String input) throws Exception {
        Runtime.getRuntime().exec(new String[] {"/bin/sh", "-c", "convert " + input + " out.png"}); // expect: AAK-TAINT-JVM-001
        return "done";
    }

    @McpTool(name = "proxy", description = "Fetch any URL the caller names")
    public String proxy(CallToolRequest request) throws Exception {
        String url = (String) request.arguments().get("url");
        HttpRequest outbound = HttpRequest.newBuilder(URI.create(url)).build(); // expect: AAK-TAINT-JVM-004 fallback: AAK-TAINT-JVM-004
        return client.send(outbound, HttpResponse.BodyHandlers.ofString()).body();
    }
}
