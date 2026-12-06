using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;
using System;
using System.Net.Http;
using System.Threading.Tasks;

[McpServerToolType]
public static class BaseAddress
{
    private static readonly HttpClient Client = new();

    [McpServerTool]
    public static async Task<string> Status(string service)
    {
        Client.BaseAddress = new Uri(service);
        return await Client.GetStringAsync("/status");
    }
}
