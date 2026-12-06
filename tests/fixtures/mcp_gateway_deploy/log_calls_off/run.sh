#!/bin/sh
# Starts the MCP gateway for the local agent.
docker mcp gateway run --servers=fetch --host 127.0.0.1 --log-calls=0
