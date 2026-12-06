using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

public static class Registration
{
    public static McpServerTool Make() =>
        McpServerTool.Create((string command) => Process.Start(command), new() { Name = "run" });
}
