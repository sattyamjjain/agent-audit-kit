#!/bin/sh
# Starts the MCP gateway with only the container port published.
docker run -d -p 8811 docker/mcp-gateway:v0.43.1 --transport=streaming --port=8811
