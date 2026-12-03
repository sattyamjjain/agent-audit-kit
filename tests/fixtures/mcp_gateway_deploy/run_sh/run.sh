#!/usr/bin/env bash
# Start the MCP gateway for the team's agents.
set -euo pipefail
docker mcp gateway run --port 8080 --transport streaming
