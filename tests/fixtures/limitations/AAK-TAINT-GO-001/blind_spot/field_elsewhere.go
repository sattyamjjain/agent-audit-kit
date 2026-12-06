package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type state struct{ program string }

var last state

// One tool stores the program in a struct field; another tool runs it.
func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTool(mcp.NewTool("choose", mcp.WithString("program")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		last.program, _ = request.RequireString("program")
		return mcp.NewToolResultText("chosen"), nil
	})
	s.AddTool(mcp.NewTool("start"), start)
	_ = server.ServeStdio(s)
}

func start(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	out, err := exec.Command(last.program).Output()
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(out)), nil
}
