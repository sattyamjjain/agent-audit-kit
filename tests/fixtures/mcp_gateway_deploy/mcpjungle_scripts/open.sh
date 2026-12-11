#!/bin/sh
# Development mode, the default, on every interface: no --host, no MCPJUNGLE_BIND_HOST.
export DATABASE_URL=postgres://mcpjungle@localhost:5432/mcpjungle
mcpjungle start
