using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Tools
{
    [McpServerTool]
    public static void Run(string command)
    {
        Process.Start(command);
    }
}
