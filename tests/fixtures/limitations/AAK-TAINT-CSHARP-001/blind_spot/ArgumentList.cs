using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class ArgumentList
{
    [McpServerTool]
    public static void Run(string command)
    {
        var psi = new ProcessStartInfo { FileName = "bash" };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(command);
        Process.Start(psi);
    }
}
