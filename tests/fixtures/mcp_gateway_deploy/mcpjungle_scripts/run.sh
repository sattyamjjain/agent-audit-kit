#!/bin/sh
# Line 3: development mode, published on every interface, the working directory mounted.
docker run -d -p 8080:8080 -v "$PWD":/host:ro ghcr.io/mcpjungle/mcpjungle:latest-stdio
# Line 5: enterprise mode, published on every interface.
docker run -d -p 8080:8080 mcpjungle/mcpjungle:0.4.7 start --enterprise
# Line 7: published on loopback only.
docker run -d -p 127.0.0.1:8080:8080 docker.io/mcpjungle/mcpjungle:0.4.7
