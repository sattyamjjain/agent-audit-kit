package main

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var conn *pgx.Conn

// Another driver's query API (pgx, not database/sql) is not a sink.
func main() {
	s := server.NewMCPServer("users", "1.0.0")
	s.AddTool(mcp.NewTool("find_user", mcp.WithString("name")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := request.GetString("name", "")
		rows, err := conn.Query(ctx, fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name))
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		rows.Close()
		return mcp.NewToolResultText("ok"), nil
	})
	_ = server.ServeStdio(s)
}
