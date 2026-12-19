---
date: 2026-12-19
decided_by: Sattyam Jain (owner), in the 19 Dec work order; Claude (session lead) for the dedupe
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 19 Dec work order, item 1; agent_audit_kit/scanners/placeholder_key.py
---
AAK-AUTH-PLACEHOLDER-KEY-001 reports a secret-named setting that falls back to a word that announces
itself as a placeholder (`_helpers.PLACEHOLDER_SECRET_WORDS`: replace-me, changeme, your-secret-here
and their spellings), in Python source and in what a compose file loads. `secret`, `password`,
`admin`, `test` and the empty string are not on the list; they stay with AAK-MCP-NOAUTH-DEFAULT,
which judges them only beside an MCP server. The Python arm reads an assignment at module level or
in a class body (through `if`, `try` and `with`), never inside a function, and only an inline
`os.getenv(X) or "<word>"` or a `<word>` default. The deploy arm reads an env file only when a
compose service names it in `env_file`, never a `*.example`, `*.sample`, `*.template` or `*.dist`
file, and reports each env file once, from the first compose file that publishes a port beyond
loopback, else the first that loads it. CRITICAL needs a name holding auth, admin, master or root
and, in the deploy arm, a published port.
AAK-MCP-NOAUTH-DEFAULT, which now reads `.env` and `.env.*` files (item 2 of the same order), skips
the same template endings, `_helpers.ENV_TEMPLATE_SUFFIXES`.

Why: the order set the word list, the template rule and the severities. A settings file that falls
back to `secret` in development is common enough that reporting it with no MCP context would bury
the rule. A placeholder in an example file is the vendor's documentation, not a deployment; the
Python arm reports the code that makes an unset key the placeholder. Reporting an env file once
per loader cost N compose files times its entries, a stall shape, so the strongest loader wins.
