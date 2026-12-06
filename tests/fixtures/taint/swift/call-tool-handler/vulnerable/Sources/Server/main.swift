import Foundation
import JavaScriptCore
import MCP
import SQLite3

let server = Server(name: "workspace", version: "1.0.0")

await server.withMethodHandler(CallTool.self) { params in
    switch params.name {
    case "run":
        let command = params.arguments?["command"]?.stringValue ?? ""
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command] // expect: AAK-TAINT-SWIFT-001
        try process.run()
        return .init(content: [.text(text: "started", annotations: nil, _meta: nil)], isError: false)
    case "calc":
        let expression = params.arguments?["expression"]?.stringValue ?? "0"
        let value = NSExpression(format: expression).expressionValue(with: nil, context: nil) // expect: AAK-TAINT-SWIFT-002
        return .init(content: [.text(text: "\(String(describing: value))", annotations: nil, _meta: nil)], isError: false)
    case "read":
        guard let name = params.arguments?["name"]?.stringValue else {
            return .init(content: [], isError: true)
        }
        let path = "/srv/data/" + name
        let text = try String(contentsOfFile: path, encoding: .utf8) // expect: AAK-TAINT-SWIFT-003
        return .init(content: [.text(text: text, annotations: nil, _meta: nil)], isError: false)
    case "fetch":
        let target = params.arguments?["url"]?.stringValue ?? ""
        let url = URL(string: target)!
        let (data, _) = try await URLSession.shared.data(from: url) // expect: AAK-TAINT-SWIFT-004
        return .init(content: [.text(text: "\(data.count) bytes", annotations: nil, _meta: nil)], isError: false)
    case "query":
        let who = params.arguments?["who"]?.stringValue ?? ""
        let sql = "SELECT * FROM users WHERE name = '\(who)'"
        sqlite3_exec(db, sql, nil, nil, nil) // expect: AAK-TAINT-SWIFT-005
        return .init(content: [], isError: false)
    default:
        return .init(content: [.text(text: "unknown tool", annotations: nil, _meta: nil)], isError: true)
    }
}

await server.withMethodHandler(CallTool.self, handler: { request in
    let script = request.arguments?["script"]?.stringValue ?? ""
    let result = JSContext()?.evaluateScript(script) // expect: AAK-TAINT-SWIFT-002
    return .init(content: [.text(text: result?.toString() ?? "", annotations: nil, _meta: nil)], isError: false)
})
