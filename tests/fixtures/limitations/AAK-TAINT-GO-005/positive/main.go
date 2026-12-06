package main

import (
	"context"
	"database/sql"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var db *sql.DB

func main() {
	s := server.NewMCPServer("users", "1.0.0")
	s.AddTool(mcp.NewTool("delete_user", mcp.WithString("name")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, err := request.RequireString("name")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		query := "DELETE FROM users WHERE name = '"
		query += name
		query += "'"
		if _, err := db.ExecContext(ctx, query); err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText("deleted"), nil
	})
	_ = server.ServeStdio(s)
}
