using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Files
{
    [McpServerTool]
    public static string Read(string path)
    {
        return File.ReadAllText(Path.Combine("/srv/data", path));
    }
}
