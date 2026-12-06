using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class CopiedTwice
{
    [McpServerTool]
    public static void Run(string command)
    {
        var first = command;
        var second = first;
        Process.Start(second);
    }
}
