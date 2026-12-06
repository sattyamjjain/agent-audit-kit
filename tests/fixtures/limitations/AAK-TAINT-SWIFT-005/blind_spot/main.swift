import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let sql = params.arguments?["sql"]?.stringValue ?? ""
    sqlite3_exec(db, sql, nil, nil, nil)
    return .init(content: [], isError: false)
}
