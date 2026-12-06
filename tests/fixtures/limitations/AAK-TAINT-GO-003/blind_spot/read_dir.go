package main

import (
	"context"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ListInput struct {
	Dir string `json:"dir"`
}

type Empty struct{}

// Listing any directory the caller names discloses what is in it: not reported.
func list(ctx context.Context, req *mcp.CallToolRequest, in ListInput) (*mcp.CallToolResult, Empty, error) {
	entries, err := os.ReadDir(in.Dir)
	if err != nil {
		return nil, Empty{}, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Join(names, "\n")}}}, Empty{}, nil
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "files", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "list"}, list)
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
}
