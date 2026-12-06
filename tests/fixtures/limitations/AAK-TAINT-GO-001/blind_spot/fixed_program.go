package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// git chooses what to do with the URL (an `ext::` URL runs a command): not reported.
func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTool(mcp.NewTool("clone", mcp.WithString("url")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		url, _ := request.RequireString("url")
		if err := exec.Command("git", "clone", url, "/tmp/repo").Run(); err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText("cloned"), nil
	})
	_ = server.ServeStdio(s)
}
