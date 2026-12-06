using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class Make
{
    [McpServerTool]
    public static object Make(string typeName)
    {
        return System.Activator.CreateInstance(System.Type.GetType(typeName)!)!;
    }
}
