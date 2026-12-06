import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let target = params.arguments?["url"]?.stringValue ?? ""
    let url = URL(string:
        target)!
    _ = try await URLSession.shared.data(from: url)
    return .init(content: [], isError: false)
}
