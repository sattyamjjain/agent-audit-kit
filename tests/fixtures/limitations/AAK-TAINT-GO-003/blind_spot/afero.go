package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/afero"
)

type FileInput struct {
	Name string `json:"name"`
}

type Empty struct{}

var fs = afero.NewOsFs()

// A file helper of another package is not a sink.
func read(ctx context.Context, req *mcp.CallToolRequest, in FileInput) (*mcp.CallToolResult, Empty, error) {
	data, err := afero.ReadFile(fs, in.Name)
	if err != nil {
		return nil, Empty{}, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, Empty{}, nil
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "files", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "read"}, read)
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
}
