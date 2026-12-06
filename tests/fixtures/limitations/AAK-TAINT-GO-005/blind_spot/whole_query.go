package main

import (
	"context"
	"database/sql"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var db *sql.DB

// The caller's whole statement, passed as it is: not reported.
func main() {
	s := server.NewMCPServer("sql", "1.0.0")
	s.AddTool(mcp.NewTool("query", mcp.WithString("sql")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		statement, err := request.RequireString("sql")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		rows, err := db.QueryContext(ctx, statement)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer rows.Close()
		return mcp.NewToolResultText("ok"), nil
	})
	_ = server.ServeStdio(s)
}
