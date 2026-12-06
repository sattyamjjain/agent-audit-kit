package main

import (
	"context"
	"database/sql"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var db *sql.DB

type RunInput struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
}

type WriteInput struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

type LookupInput struct {
	Key string `json:"key"`
}

type Empty struct{}

func run(ctx context.Context, req *mcp.CallToolRequest, in RunInput) (*mcp.CallToolResult, Empty, error) {
	out, err := exec.CommandContext(ctx, in.Program, in.Args...).Output() // expect: AAK-TAINT-GO-001
	if err != nil {
		return nil, Empty{}, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, Empty{}, nil
}

func write(ctx context.Context, req *mcp.CallToolRequest, in WriteInput) (*mcp.CallToolResult, Empty, error) {
	target := filepath.Join("/srv/data", in.Name)
	return nil, Empty{}, save(target, in.Body)
}

func save(path string, body string) error {
	return os.WriteFile(path, []byte(body), 0o600) // expect: AAK-TAINT-GO-003
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "files", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "run", Description: "run a program"}, run)
	mcp.AddTool(server, &mcp.Tool{Name: "write", Description: "write a file"}, write)
	mcp.AddTool(server, &mcp.Tool{Name: "lookup", Description: "look a key up"},
		func(ctx context.Context, req *mcp.CallToolRequest, in LookupInput) (*mcp.CallToolResult, Empty, error) {
			var sb strings.Builder
			sb.WriteString("SELECT value FROM kv WHERE key = '")
			sb.WriteString(in.Key)
			sb.WriteString("'")
			rows, err := db.Query(sb.String()) // expect: AAK-TAINT-GO-005
			if err != nil {
				return nil, Empty{}, err
			}
			defer rows.Close()
			return nil, Empty{}, nil
		})
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
