#!/bin/sh
# Starts the MCP gateway; a bool flag takes its value only after '='.
docker mcp gateway run --servers=fetch --host 127.0.0.1 --log-calls false
