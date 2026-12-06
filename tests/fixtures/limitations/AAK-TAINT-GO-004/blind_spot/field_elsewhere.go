package main

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// `h.client` is an *http.Client, but the struct declaring it is in types.go.
func (h *handlers) fetch(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target := request.GetString("url", "")
	resp, err := h.client.Get(target)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}

func main() {
	h := newHandlers()
	s := server.NewMCPServer("fetch", "1.0.0")
	s.AddTool(mcp.NewTool("fetch", mcp.WithString("url")), h.fetch)
	_ = server.ServeStdio(s)
}
