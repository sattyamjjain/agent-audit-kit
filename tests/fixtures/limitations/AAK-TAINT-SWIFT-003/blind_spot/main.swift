import Foundation
import MCP

func readFile(_ arguments: [String: Value]?) throws -> String {
    let name = arguments?["name"]?.stringValue ?? ""
    return try String(contentsOfFile: "/srv/data/" + name, encoding: .utf8)
}

await server.withMethodHandler(CallTool.self) { params in
    switch params.name {
    case "read":
        let text = try readFile(params.arguments)
        return .init(content: [.text(text: text, annotations: nil, _meta: nil)], isError: false)
    default:
        return .init(content: [], isError: true)
    }
}
