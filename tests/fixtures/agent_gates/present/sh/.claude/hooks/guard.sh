#!/bin/sh
# A PreToolUse gate: a command that removes a tree is refused.
input=$(cat)
case "$input" in *'rm -rf'*) echo "refused: rm -rf" >&2; exit 2 ;; esac
exit 0
