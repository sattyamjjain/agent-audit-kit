using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.SemanticKernel;

public sealed class FilePlugin
{
    private readonly HttpClient _http = new();

    [KernelFunction("weather"), Description("Today's weather for a city")]
    public async Task<string> WeatherAsync(Kernel kernel, string city)
    {
        return await _http.GetStringAsync("https://weather.example.com/today?city=" + city); // fallback: AAK-TAINT-CSHARP-004
    }

    [KernelFunction]
    public string Extension(string path)
    {
        return Path.GetExtension(path);
    }

    [KernelFunction]
    public string Preview(string path)
    {
        return File.ReadAllText(Path.Combine("/srv/previews", Path.GetFileName(path))); // fallback: AAK-TAINT-CSHARP-003
    }
}
