import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let name = params.arguments?["name"]?.stringValue ?? ""
    _ = try String(contentsOfFile: "/srv/data/" + name, encoding: .utf8)
    return .init(content: [], isError: false)
}
