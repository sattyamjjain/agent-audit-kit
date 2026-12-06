using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;
using Microsoft.Data.SqlClient;

[McpServerToolType]
public static class WholeQuery
{
    [McpServerTool]
    public static object Report(string sql)
    {
        using var command = new SqlCommand(sql, Db.Connection);
        return command.ExecuteScalar();
    }
}
