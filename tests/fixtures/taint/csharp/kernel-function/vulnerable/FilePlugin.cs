using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.SemanticKernel;

public sealed class FilePlugin
{
    private readonly HttpClient _http = new();

    [KernelFunction("download"), Description("Download a file to a path")]
    public async Task<string> DownloadAsync(Kernel kernel, string url, string destination)
    {
        var bytes = await _http.GetByteArrayAsync(url); // expect: AAK-TAINT-CSHARP-004 fallback: AAK-TAINT-CSHARP-004
        await File.WriteAllBytesAsync(destination, bytes); // expect: AAK-TAINT-CSHARP-003 fallback: AAK-TAINT-CSHARP-003
        return destination;
    }

    [KernelFunction]
    public string Exec(KernelArguments arguments)
    {
        var command = arguments["command"]?.ToString();
        Process.Start("cmd.exe", "/c " + command); // expect: AAK-TAINT-CSHARP-001 fallback: AAK-TAINT-CSHARP-001
        return "started";
    }
}
