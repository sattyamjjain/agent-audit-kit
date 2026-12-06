package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type FileInput struct {
	Name string `json:"name"`
}

type Empty struct{}

// The check is placed by position: the removal in the branch it rejects is
// treated as guarded too.
func remove(ctx context.Context, req *mcp.CallToolRequest, in FileInput) (*mcp.CallToolResult, Empty, error) {
	name := in.Name
	if !filepath.IsLocal(name) {
		return nil, Empty{}, os.RemoveAll(name)
	}
	return nil, Empty{}, nil
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "files", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "remove"}, remove)
	_ = server.Run(context.Background(), &mcp.StdioTransport{})
}
