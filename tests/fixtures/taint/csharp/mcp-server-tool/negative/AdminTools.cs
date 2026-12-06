using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class AdminTools
{
    private const string Root = "/srv/files/";

    [McpServerTool, Description("Show a commit log")]
    public static string Log(string reference)
    {
        using var process = Process.Start("git", "log --oneline " + reference); // fallback: AAK-TAINT-CSHARP-001
        return process.StandardOutput.ReadToEnd();
    }

    [McpServerTool(Name = "read_file"), Description("Read a file under the root")]
    public static string ReadFile(string path)
    {
        var full = Path.GetFullPath(Path.Combine(Root, path));
        if (!full.StartsWith(Root, StringComparison.Ordinal))
        {
            throw new ArgumentException("outside the root");
        }
        return File.ReadAllText(full); // fallback: AAK-TAINT-CSHARP-003
    }

    [McpServerTool, Description("Fetch one item")]
    public static async Task<string> Item(HttpClient http, int id)
    {
        return await http.GetStringAsync($"https://api.example.com/items/{id}"); // fallback: AAK-TAINT-CSHARP-004
    }

    [McpServerTool, Description("Count a customer's orders")]
    public static int Orders(string customer)
    {
        using var command = new SqlCommand("SELECT COUNT(*) FROM Orders WHERE Customer = @customer", Db.Connection);
        command.Parameters.AddWithValue("@customer", customer);
        return (int)command.ExecuteScalar();
    }

    [McpServerTool, Description("Read the configured file")]
    public static string Configured([FromServices] IConfiguration config, string label)
    {
        return File.ReadAllText(config["export:path"]!);
    }

    public static string NotATool(string command)
    {
        return Process.Start("cmd.exe", "/c " + command).StandardOutput.ReadToEnd();
    }
}

internal static class Db
{
    public static SqlConnection Connection { get; } = new SqlConnection("Server=.;Database=shop");
}
