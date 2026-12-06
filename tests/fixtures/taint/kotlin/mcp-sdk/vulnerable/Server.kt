package demo

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.io.File
import java.sql.Statement
import kotlinx.serialization.json.jsonPrimitive

fun configure(server: Server, statement: Statement) {
    server.addTool(name = "run", description = "Run a command") { request ->
        val command = request.arguments?.get("command")?.jsonPrimitive?.content ?: ""
        val process = ProcessBuilder("bash", "-c", command).start() // expect: AAK-TAINT-JVM-001 fallback: AAK-TAINT-JVM-001
        CallToolResult(content = listOf(TextContent(process.inputStream.bufferedReader().readText())))
    }
    server.addTool(name = "read", description = "Read a file") { request ->
        val path = request.params.arguments?.get("path")?.jsonPrimitive?.content ?: ""
        CallToolResult(content = listOf(TextContent(File(path).readText()))) // expect: AAK-TAINT-JVM-003 fallback: AAK-TAINT-JVM-003
    }
    server.addTool(name = "lookup", description = "Look up a name") {
        val name = it.arguments?.get("name")?.jsonPrimitive?.content
        statement.executeQuery("SELECT * FROM people WHERE name = '$name'") // expect: AAK-TAINT-JVM-005 fallback: AAK-TAINT-JVM-005
        CallToolResult(content = listOf())
    }
}
