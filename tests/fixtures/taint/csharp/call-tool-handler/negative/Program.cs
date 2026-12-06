using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ModelContextProtocol.Protocol;

var builder = Host.CreateApplicationBuilder(args);
var connection = new SqliteConnection("Data Source=docs.db");

builder.Services.AddMcpServer()
    .WithStdioServerTransport()
    .WithCallToolHandler(async (request, cancellationToken) =>
    {
        if (request.Params?.Arguments?.TryGetValue("title", out var title) == true)
        {
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT body FROM docs WHERE title = $title";
            command.Parameters.AddWithValue("$title", title.GetString());
            return new CallToolResult { Content = [] };
        }
        using var audit = connection.CreateCommand();
        audit.CommandText = "INSERT INTO calls (tool) VALUES ('" + request.Params?.Name + "')"; // fallback: AAK-TAINT-CSHARP-005
        return new CallToolResult { IsError = true };
    });

await builder.Build().RunAsync();
