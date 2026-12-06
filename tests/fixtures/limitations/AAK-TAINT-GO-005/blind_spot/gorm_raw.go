package main

import (
	"context"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"gorm.io/gorm"
)

var db *gorm.DB

// An ORM's raw-query API is not a sink.
func main() {
	s := server.NewMCPServer("users", "1.0.0")
	s.AddTool(mcp.NewTool("find_user", mcp.WithString("name")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := request.GetString("name", "")
		var count int64
		db.Raw(fmt.Sprintf("SELECT count(*) FROM users WHERE name = '%s'", name)).Scan(&count)
		return mcp.NewToolResultText(fmt.Sprint(count)), nil
	})
	_ = server.ServeStdio(s)
}
