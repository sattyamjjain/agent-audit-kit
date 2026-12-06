package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ReadInput struct {
	Name string `json:"name"`
}

type Empty struct{}

func read(ctx context.Context, req *mcp.CallToolRequest, in ReadInput) (*mcp.CallToolResult, Empty, error) {
	data, err := os.ReadFile(filepath.Join("/srv/notes", in.Name))
	if err != nil {
		return nil, Empty{}, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, Empty{}, nil
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "read"}, read)
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
}
