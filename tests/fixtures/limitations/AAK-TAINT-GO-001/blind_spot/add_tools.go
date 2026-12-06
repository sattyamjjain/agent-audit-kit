package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// A tool added through AddTools and a ServerTool value is not read.
func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTools(server.ServerTool{
		Tool: mcp.NewTool("run", mcp.WithString("program")),
		Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			program, _ := request.RequireString("program")
			out, err := exec.Command(program).Output()
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			return mcp.NewToolResultText(string(out)), nil
		},
	})
	_ = server.ServeStdio(s)
}
