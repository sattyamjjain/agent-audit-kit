import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let ref = params.arguments?["ref"]?.stringValue ?? ""
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    process.arguments = ["log", ref]
    try process.run()
    return .init(content: [], isError: false)
}
