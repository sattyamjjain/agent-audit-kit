import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let command = params.arguments?["command"]?.stringValue ?? ""
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/sh")
    process.arguments = ["-c", command]
    try process.run()
    return .init(content: [], isError: false)
}
