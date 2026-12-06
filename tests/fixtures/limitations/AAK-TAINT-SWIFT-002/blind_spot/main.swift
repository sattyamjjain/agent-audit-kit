import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let filter = params.arguments?["filter"]?.stringValue ?? "TRUEPREDICATE"
    _ = NSPredicate(format: filter).evaluate(with: nil)
    return .init(content: [], isError: false)
}
