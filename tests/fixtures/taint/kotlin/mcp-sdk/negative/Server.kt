package demo

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.nio.file.Paths
import kotlin.io.path.readText
import kotlinx.serialization.json.jsonPrimitive

private val root = Paths.get("/srv/data")

fun configure(server: Server) {
    server.addTool(name = "log", description = "Show a commit log") { request ->
        val ref = request.arguments?.get("ref")?.jsonPrimitive?.content ?: "HEAD"
        val process = ProcessBuilder("git", "log", "--oneline", ref).start() // fallback: AAK-TAINT-JVM-001
        CallToolResult(content = listOf(TextContent(process.inputStream.bufferedReader().readText())))
    }
    server.addTool(name = "read", description = "Read a file under the data root") { request ->
        val name = request.arguments?.get("name")?.jsonPrimitive?.content ?: ""
        val target = root.resolve(name).normalize()
        if (!target.startsWith(root)) throw IllegalArgumentException("outside the data root")
        CallToolResult(content = listOf(TextContent(target.readText())))
    }
    server.addTool(name = "whoami", description = "Name the tool") { request ->
        CallToolResult(content = listOf(TextContent(Runtime.getRuntime().exec(arrayOf("echo", request.name)).toString()))) // fallback: AAK-TAINT-JVM-001
    }
}
