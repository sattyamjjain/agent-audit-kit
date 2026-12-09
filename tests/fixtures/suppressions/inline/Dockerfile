# Inline suppression fixture: the # family, by file name (tests/test_suppression_inline.py).
# Docker reads `#` as a comment only at the start of a line, so the trailing directive sits
# on a RUN line, where the shell drops it; after a LABEL or ENV it would not parse
# (tests/test_dockerfiles_parse.py).
FROM scratch
RUN echo trailing_target  # aak-ignore: AAK-MCP-009 internal gateway, approved
# aak-ignore: AAK-MCP-009 approved in SEC-1
# a second comment line in the same block
LABEL above_target=2
# aak-ignore: AAK-MCP-009 six lines up, out of reach
# one
# two
# three
# four
# five
LABEL far_target=3
