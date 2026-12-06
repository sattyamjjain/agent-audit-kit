import Foundation
import MCP

await server.withMethodHandler(CallTool.self) { params in
    let expression = params.arguments?["expression"]?.stringValue ?? "0"
    _ = NSExpression(format: expression).expressionValue(with: nil, context: nil)
    return .init(content: [], isError: false)
}
