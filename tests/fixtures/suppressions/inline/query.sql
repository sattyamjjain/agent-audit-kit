-- Inline suppression fixture: the -- family in SQL (tests/test_suppression_inline.py).
SELECT 1 AS trailing_target; -- aak-ignore: AAK-MCP-009 internal gateway, approved
-- aak-ignore: AAK-MCP-009 approved in SEC-1
-- a second comment line in the same block
SELECT 2 AS above_target;
-- aak-ignore: AAK-MCP-009 six lines up, out of reach
-- one
-- two
-- three
-- four
-- five
SELECT 3 AS far_target;
