using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Helper
{
    [McpServerTool]
    public static void Run(string command)
    {
        Launch(command);
    }

    private static void Launch(string program)
    {
        Process.Start(program);
    }
}
