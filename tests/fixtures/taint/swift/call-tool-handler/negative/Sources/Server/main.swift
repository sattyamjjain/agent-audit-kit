import Foundation
import MCP
import SQLite3

let server = Server(name: "workspace", version: "1.0.0")

await server.withMethodHandler(CallTool.self) { params in
    switch params.name {
    case "git_log":
        let ref = params.arguments?["ref"]?.stringValue ?? "HEAD"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["log", "--", ref]
        try process.run()
        return .init(content: [], isError: false)
    case "item":
        let id = params.arguments?["id"]?.stringValue ?? ""
        let url = URL(string: "https://api.example.com/items/\(id)")!
        let (data, _) = try await URLSession.shared.data(from: url)
        return .init(content: [.text(text: "\(data.count) bytes", annotations: nil, _meta: nil)], isError: false)
    case "count":
        let sql = "SELECT count(*) FROM users"
        sqlite3_exec(db, sql, nil, nil, nil)
        return .init(content: [], isError: false)
    default:
        try FileManager.default.removeItem(atPath: "/tmp/cache/" + params.name)
        return .init(content: [], isError: true)
    }
}

await server.withMethodHandler(ListTools.self) { params in
    try FileManager.default.removeItem(atPath: params.cursor ?? "/tmp/none")
    return .init(tools: [])
}
