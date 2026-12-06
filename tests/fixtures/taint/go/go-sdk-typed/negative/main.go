package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const root = "/srv/data"

type CloneInput struct {
	Repo string `json:"repo"`
}

type FileInput struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

type WaitInput struct {
	Seconds string `json:"seconds"`
}

type Empty struct{}

// A fixed program, the argument after `--`: it chooses neither the program nor a script.
func clone(ctx context.Context, req *mcp.CallToolRequest, in CloneInput) (*mcp.CallToolResult, Empty, error) {
	err := exec.CommandContext(ctx, "git", "clone", "--", in.Repo, "/tmp/repo").Run()
	return nil, Empty{}, err
}

// A checked filepath.Rel: a name that leaves the root is refused.
func write(ctx context.Context, req *mcp.CallToolRequest, in FileInput) (*mcp.CallToolResult, Empty, error) {
	target := filepath.Join(root, in.Name)
	rel, err := filepath.Rel(root, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, Empty{}, errors.New("outside the root")
	}
	return nil, Empty{}, os.WriteFile(target, []byte(in.Body), 0o600)
}

// A HasPrefix check on the cleaned path.
func read(ctx context.Context, req *mcp.CallToolRequest, in FileInput) (*mcp.CallToolResult, Empty, error) {
	clean := filepath.Clean(filepath.Join(root, in.Name))
	if !strings.HasPrefix(clean, root+string(os.PathSeparator)) {
		return nil, Empty{}, errors.New("outside the root")
	}
	_, err := os.ReadFile(clean)
	return nil, Empty{}, err
}

// An os.Root keeps every name it opens inside its directory.
func create(ctx context.Context, req *mcp.CallToolRequest, in FileInput) (*mcp.CallToolResult, Empty, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, Empty{}, err
	}
	defer dir.Close()
	f, err := dir.Create(in.Name)
	if err != nil {
		return nil, Empty{}, err
	}
	return nil, Empty{}, f.Close()
}

// A number parsed from the argument carries nothing into the script.
func wait(ctx context.Context, req *mcp.CallToolRequest, in WaitInput) (*mcp.CallToolResult, Empty, error) {
	n, err := strconv.Atoi(in.Seconds)
	if err != nil {
		return nil, Empty{}, err
	}
	return nil, Empty{}, exec.Command("sh", "-c", "sleep "+strconv.Itoa(n)).Run()
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "files", Version: "v1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "clone"}, clone)
	mcp.AddTool(server, &mcp.Tool{Name: "write"}, write)
	mcp.AddTool(server, &mcp.Tool{Name: "read"}, read)
	mcp.AddTool(server, &mcp.Tool{Name: "create"}, create)
	mcp.AddTool(server, &mcp.Tool{Name: "wait"}, wait)
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
