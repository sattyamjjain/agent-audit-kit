#!/bin/sh
# Starts the MCP gateway published on loopback, with a host port Docker picks.
docker run -d -p 127.0.0.1::8811 docker/mcp-gateway:v0.43.1 --transport=streaming --port=8811
