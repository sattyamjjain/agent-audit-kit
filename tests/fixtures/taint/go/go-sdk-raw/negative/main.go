package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var db *sql.DB

type itemArgs struct {
	ID string `json:"id"`
}

func item(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args itemArgs
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return nil, err
	}
	// A fixed host in the format: the argument only chooses the path.
	resp, err := http.Get(fmt.Sprintf("https://api.example.com/v1/items/%s", args.ID))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// A parameterised statement.
	if _, err := db.ExecContext(ctx, "UPDATE items SET seen = 1 WHERE id = $1", args.ID); err != nil {
		return nil, err
	}
	// The tool's name, not its arguments.
	if _, err := os.Stat(req.Params.Name); err != nil {
		log.Println(err)
	}
	return &mcp.CallToolResult{}, nil
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "items", Version: "v1.0.0"}, nil)
	server.AddTool(&mcp.Tool{Name: "item"}, item)
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
