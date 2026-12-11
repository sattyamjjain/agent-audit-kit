#!/bin/sh
# Development mode on loopback only: the bind an earlier export gives `mcpjungle start`.
export MCPJUNGLE_BIND_HOST=127.0.0.1
mcpjungle start
