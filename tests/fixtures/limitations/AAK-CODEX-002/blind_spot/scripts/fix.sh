#!/bin/sh
codex --sandbox danger-full-access exec "make the tests pass"
codex --dangerously-bypass-approvals-and-sandbox exec "make the tests pass"
