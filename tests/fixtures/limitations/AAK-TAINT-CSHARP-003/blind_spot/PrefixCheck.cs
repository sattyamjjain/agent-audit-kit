using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class PrefixCheck
{
    [McpServerTool]
    public static string Read(string path)
    {
        var full = Path.GetFullPath(Path.Combine("/srv/data", path));
        if (!full.StartsWith("/srv/data"))
        {
            throw new System.ArgumentException("outside the data root");
        }
        return File.ReadAllText(full);
    }
}
