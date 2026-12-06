using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;
using Microsoft.Data.SqlClient;

[McpServerToolType]
public static class Orders
{
    [McpServerTool]
    public static object Count(string customer)
    {
        using var command = new SqlCommand($"SELECT COUNT(*) FROM Orders WHERE Customer = '{customer}'", Db.Connection);
        return command.ExecuteScalar();
    }
}
