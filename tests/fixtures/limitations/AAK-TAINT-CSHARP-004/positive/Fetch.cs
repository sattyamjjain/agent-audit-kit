using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;
using System.Net.Http;
using System.Threading.Tasks;

[McpServerToolType]
public static class Fetch
{
    [McpServerTool]
    public static async Task<string> Fetch(HttpClient http, string url)
    {
        return await http.GetStringAsync(url);
    }
}
