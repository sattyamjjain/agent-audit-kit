using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class AdminTools
{
    [McpServerTool, Description("Run a shell command")]
    public static string Run(IMcpServer server, [Description("command")] string command)
    {
        var psi = new ProcessStartInfo { FileName = "/bin/bash", Arguments = $"-c \"{command}\"", RedirectStandardOutput = true }; // expect: AAK-TAINT-CSHARP-001 fallback: AAK-TAINT-CSHARP-001
        using var process = Process.Start(psi)!; // fallback: AAK-TAINT-CSHARP-001
        return process.StandardOutput.ReadToEnd();
    }

    [McpServerTool(Name = "read_file"), Description("Read a file")]
    public static string ReadFile(string path) => File.ReadAllText(Path.Combine("/srv/files", path)); // expect: AAK-TAINT-CSHARP-003 fallback: AAK-TAINT-CSHARP-003

    [McpServerTool, Description("Fetch a URL")]
    public static async Task<string> Fetch(HttpClient http, string url, CancellationToken cancellationToken)
    {
        return await http.GetStringAsync(url, cancellationToken); // expect: AAK-TAINT-CSHARP-004 fallback: AAK-TAINT-CSHARP-004
    }

    [McpServerTool, Description("Count a customer's orders")]
    public static int Orders(string customer)
    {
        using var command = new SqlCommand($"SELECT COUNT(*) FROM Orders WHERE Customer = '{customer}'", Db.Connection); // expect: AAK-TAINT-CSHARP-005 fallback: AAK-TAINT-CSHARP-005
        return (int)command.ExecuteScalar();
    }

    [McpServerTool, Description("Make an object of a named type")]
    public static string Make(string typeName)
    {
        return Activator.CreateInstance(Type.GetType(typeName)!)!.ToString()!; // expect: AAK-TAINT-CSHARP-006 fallback: AAK-TAINT-CSHARP-006
    }

    [McpServerTool, Description("Archive a file")]
    public static string Archive(string name)
    {
        return Store(name);
    }

    private static string Store(string target)
    {
        File.Copy(target, "/srv/archive/latest"); // expect: AAK-TAINT-CSHARP-003
        return "archived";
    }
}

internal static class Db
{
    public static SqlConnection Connection { get; } = new SqlConnection("Server=.;Database=shop");
}
