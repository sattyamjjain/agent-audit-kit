package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var db *sql.DB

type FetchArgs struct {
	URL string `json:"url"`
}

func main() {
	s := server.NewMCPServer("ops", "1.0.0", server.WithToolCapabilities(true))

	s.AddTool(mcp.NewTool("run", mcp.WithString("command", mcp.Required())),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			command, err := request.RequireString("command")
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			out, err := exec.Command("sh", "-c", command).CombinedOutput() // expect: AAK-TAINT-GO-001
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			return mcp.NewToolResultText(string(out)), nil
		})
	s.AddTool(mcp.NewTool("read_note", mcp.WithString("name")), readNote)
	s.AddTool(mcp.NewTool("fetch", mcp.WithString("url")), fetch)
	s.AddTool(mcp.NewTool("find_user", mcp.WithString("name")), findUser)
	s.AddTool(mcp.NewTool("fetch_typed", mcp.WithString("url")), mcp.NewTypedToolHandler(fetchTyped))

	if err := server.ServeStdio(s); err != nil {
		fmt.Println(err)
	}
}

func readNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	data, err := os.ReadFile(filepath.Join("/srv/notes", name)) // expect: AAK-TAINT-GO-003
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

func fetch(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := request.GetArguments()
	target, _ := args["url"].(string)
	resp, err := http.Get(target) // expect: AAK-TAINT-GO-004
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return mcp.NewToolResultText(string(body)), nil
}

func findUser(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := request.BindArguments(&in); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	query := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", in.Name)
	rows, err := db.QueryContext(ctx, query) // expect: AAK-TAINT-GO-005
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer rows.Close()
	return mcp.NewToolResultText("ok"), nil
}

func fetchTyped(ctx context.Context, request mcp.CallToolRequest, args FetchArgs) (*mcp.CallToolResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, args.URL, nil) // expect: AAK-TAINT-GO-004
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}
