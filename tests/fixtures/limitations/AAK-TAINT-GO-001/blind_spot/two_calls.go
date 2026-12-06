package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTool(mcp.NewTool("run", mcp.WithString("program")), run)
	_ = server.ServeStdio(s)
}

func run(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	program, _ := request.RequireString("program")
	return prepare(program)
}

func prepare(program string) (*mcp.CallToolResult, error) {
	return launch(program)
}

// Two calls away from the handler: not followed.
func launch(program string) (*mcp.CallToolResult, error) {
	out, err := exec.Command(program).Output()
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(out)), nil
}
