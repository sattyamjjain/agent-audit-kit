import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let who = params.arguments?["who"]?.stringValue ?? ""
    sqlite3_exec(db, "DELETE FROM users WHERE name = '\(who)'", nil, nil, nil)
    return .init(content: [], isError: false)
}
