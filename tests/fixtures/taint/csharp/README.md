# C# tool-handler fixtures

Read by `tests/test_csharp_taint.py`. Each line a fixture expects reported
carries a trailing comment: `expect: <rule>` for the data-flow arm (the
`taint` extra's C# grammar, `tree-sitter-c-sharp`), `fallback: <rule>` for the
pattern arm that runs without it. A `negative/` file marks no `expect:` line.

The handler shapes follow each SDK's own documentation, checked on 2026-12-21:

| Directory | Shape | Source |
|---|---|---|
| `mcp-server-tool/` | `[McpServerToolType]` class with `[McpServerTool]` methods whose non-injected parameters are tool arguments | MCP C# SDK, [tools.html](https://csharp.sdk.modelcontextprotocol.io/concepts/tools/tools.html) and [McpServerToolAttribute](https://csharp.sdk.modelcontextprotocol.io/api/ModelContextProtocol.Server.McpServerToolAttribute.html) |
| `call-tool-handler/` | `builder.Services.AddMcpServer()...WithCallToolHandler(async (request, cancellationToken) => ...)` reading `request.Params.Arguments` | MCP C# SDK, [README.md](https://github.com/modelcontextprotocol/csharp-sdk/blob/main/README.md) and [tools.html](https://csharp.sdk.modelcontextprotocol.io/concepts/tools/tools.html) |
| `kernel-function/` | `[KernelFunction]` methods accepting scalar parameters or a `KernelArguments` dictionary | Semantic Kernel, [Adding native plugins](https://learn.microsoft.com/en-us/semantic-kernel/concepts/plugins/adding-native-plugins), [KernelFunctionAttribute](https://learn.microsoft.com/en-us/dotnet/api/microsoft.semantickernel.kernelfunctionattribute), and [KernelArguments](https://learn.microsoft.com/en-us/dotnet/api/microsoft.semantickernel.kernelarguments) |

Parameters filled in by dependency injection are never sources: `IMcpServer`,
`McpServer`, `Kernel`, `CancellationToken`, `HttpClient`, `IHttpClientFactory`,
`ILogger`, `ILoggerFactory`, `IServiceProvider`, `IProgress<...>`,
`IConfiguration`, `CultureInfo`, `IFormatProvider`, and parameters marked
`[FromServices]` or `[FromKeyedServices]`.
