package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// The host is fixed, but the path is the caller's (`../admin/reset`): not reported.
func main() {
	s := server.NewMCPServer("fetch", "1.0.0")
	s.AddTool(mcp.NewTool("item", mcp.WithString("path")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		path := request.GetString("path", "")
		resp, err := http.Get(fmt.Sprintf("https://api.example.com/v1/%s", path))
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer resp.Body.Close()
		return mcp.NewToolResultText(resp.Status), nil
	})
	_ = server.ServeStdio(s)
}
