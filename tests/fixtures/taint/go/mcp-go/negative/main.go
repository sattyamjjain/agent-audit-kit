package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var db *sql.DB

func main() {
	s := server.NewMCPServer("ops", "1.0.0", server.WithToolCapabilities(true))
	s.AddTool(mcp.NewTool("log", mcp.WithString("ref")), gitLog)
	s.AddTool(mcp.NewTool("sleep", mcp.WithNumber("seconds")), sleep)
	s.AddTool(mcp.NewTool("read_note", mcp.WithString("name")), readNote)
	s.AddTool(mcp.NewTool("user", mcp.WithString("id")), user)
	s.AddTool(mcp.NewTool("find_user", mcp.WithString("name")), findUser)
	s.AddTool(mcp.NewTool("echo_name", mcp.WithString("x")), echoName)
	if err := server.ServeStdio(s); err != nil {
		fmt.Println(err)
	}
}

// A fixed program: the argument is one of git's own arguments, not a shell script.
func gitLog(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ref, err := request.RequireString("ref")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, err := exec.Command("git", "log", "--oneline", "--", ref).Output()
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(out)), nil
}

// A number getter returns a value that carries nothing into the script.
func sleep(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	seconds := request.GetInt("seconds", 1)
	_ = exec.Command("sh", "-c", fmt.Sprintf("sleep %d", seconds)).Run()
	return mcp.NewToolResultText("done"), nil
}

// filepath.IsLocal refuses an absolute path and any `..` that leaves the root.
func readNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	if !filepath.IsLocal(name) {
		return mcp.NewToolResultError("bad name"), nil
	}
	data, err := os.ReadFile(filepath.Join("/srv/notes", name))
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

// A fixed host: the argument only chooses the path.
func user(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	id := request.GetString("id", "")
	resp, err := http.Get("https://api.example.com/users/" + url.PathEscape(id))
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}

// A parameterised query: the driver sends the name as a value.
func findUser(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := request.BindArguments(&in); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	rows, err := db.QueryContext(ctx, "SELECT id FROM users WHERE name = ?", in.Name)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer rows.Close()
	return mcp.NewToolResultText("ok"), nil
}

// The tool's own name is not an argument the caller chose freely.
func echoName(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if _, err := os.ReadFile(request.Params.Name); err != nil {
		return nil, errors.New("no such tool file")
	}
	return mcp.NewToolResultText(request.Params.Name), nil
}
