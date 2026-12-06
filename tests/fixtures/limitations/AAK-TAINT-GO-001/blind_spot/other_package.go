package main

import (
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"example.com/ops/handlers"
)

// The handler is declared in another package (handlers.Run runs
// exec.Command(program)), so it is not read.
func main() {
	s := server.NewMCPServer("ops", "1.0.0")
	s.AddTool(mcp.NewTool("run", mcp.WithString("program")), handlers.Run)
	_ = server.ServeStdio(s)
}
