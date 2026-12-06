using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class FixedProgram
{
    [McpServerTool]
    public static void Log(string reference)
    {
        Process.Start("git", "log " + reference);
    }
}
