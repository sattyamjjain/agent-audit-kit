using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Field
{
    private static string pending = "";

    [McpServerTool]
    public static void Queue(string command)
    {
        pending = command;
    }

    public static void Flush()
    {
        Process.Start(pending);
    }
}
