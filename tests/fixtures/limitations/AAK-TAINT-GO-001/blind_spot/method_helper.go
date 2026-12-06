package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type runner struct{ shell string }

// The argument is passed to a method, which is not followed.
func (r *runner) exec(line string) ([]byte, error) {
	return exec.Command(r.shell, "-c", line).Output()
}

var shell = &runner{shell: "sh"}

func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTool(mcp.NewTool("run", mcp.WithString("command")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		command, _ := request.RequireString("command")
		out, err := shell.exec(command)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(string(out)), nil
	})
	_ = server.ServeStdio(s)
}
