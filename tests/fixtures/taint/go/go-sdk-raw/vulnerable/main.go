package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mirrorArgs struct {
	URL  string `json:"url"`
	Dest string `json:"dest"`
}

func mirror(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args mirrorArgs
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(args.URL) // expect: AAK-TAINT-GO-004
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := os.Create(args.Dest) // expect: AAK-TAINT-GO-003
	if err != nil {
		return nil, err
	}
	defer out.Close()
	_, err = io.Copy(out, resp.Body)
	return &mcp.CallToolResult{}, err
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "mirror", Version: "v1.0.0"}, nil)
	server.AddTool(&mcp.Tool{Name: "mirror", Description: "copy a URL to a file"}, mirror)
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
