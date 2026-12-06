"""Inline suppression fixture: the # family in Python (tests/test_suppression_inline.py)."""

trailing_target = 1  # aak-ignore: AAK-MCP-009 internal gateway, approved

# aak-ignore: AAK-MCP-009 approved in SEC-1
# a second comment line in the same block
above_target = 2

# aak-ignore: AAK-MCP-009 six lines up, out of reach
# one
# two
# three
# four
# five
far_target = 3
