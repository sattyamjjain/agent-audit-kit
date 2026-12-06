# Code-flow precision for languages new to data flow

The Java, Kotlin, C# and Go data-flow arms (`agent_audit_kit/scanners/_taint/_jvm.py`,
`_csharp.py` and `_go.py`, run by the `jvm_taint`, `csharp_taint` and `go_taint`
scanners), the Ruby and PHP ones (`_ruby.py`, `_php.py`) and the Swift pattern
arm (`_ruby_php_swift_patterns.py`), the last three run by `ruby_php_swift_sinks`,
report under rule ids of their own, so they can stay out of a build's gate until
their precision is measured on code nobody wrote for a test. This page is where that
measurement goes. Every rule it lists as having no number is held in
`agent_audit_kit/rules/gating.py` (`HELD`, reason `UNMEASURED_CODE_FLOW`): it
reports at its severity, in every output, but `--fail-on`, `--ci`, the GitHub
Action and `aak diff --fail-on-new` do not count it. `tests/test_gating.py`
fails while this page and that table disagree.

## The bar

A rule leaves `HELD` in the change that publishes, here, 30 or more adjudicated
findings for it and a Wilson 95% lower bound of at least 60% on its precision,
with the sample size, the date and the AAK version beside the number.

## Method

Not run yet. The corpus will come from GitHub code search for each handler
shape the arms read (`@Tool` from Spring AI and LangChain4j, `@McpTool`,
`callHandler`, the Kotlin SDK's `addTool`, `[McpServerTool]`, `[KernelFunction]`,
`WithCallToolHandler`, mcp-go's and the MCP Go SDK's `AddTool`, rmcp's `#[tool]`
and `ServerHandler`'s `call_tool`, `< MCP::Tool`, `define_tool`,
`< FastMcp::Tool`, `#[McpTool]`, `->addTool(`, `extends Tool` beside
`Laravel\Mcp`, `withMethodHandler(CallTool.self)`), deduplicated by blob and frozen by repository, commit
and SHA-256 per file before anything is measured. Every finding is adjudicated
by hand up to 200 per language, a uniform sample beyond that, and the verdicts
are kept beside the results, never regenerated.

## Java and Kotlin

There is no number for Java and Kotlin yet. Held until there is:

- AAK-TAINT-JVM-001 (command)
- AAK-TAINT-JVM-003 (file path)
- AAK-TAINT-JVM-004 (outbound URL)
- AAK-TAINT-JVM-005 (SQL)
- AAK-TAINT-JVM-006 (deserialization and loading by name)

AAK-SPRING-AI-FILTER-EXPR-001 is decided by the same arm but is not held: it
reads one narrow shape that an advisory names (CVE-2026-22738), a tool argument
used as a Spring AI filter expression or filter key.

## C#

There is no number for C# yet. Held until there is:

- AAK-TAINT-CSHARP-001 (process start)
- AAK-TAINT-CSHARP-003 (file path)
- AAK-TAINT-CSHARP-004 (outbound URL)
- AAK-TAINT-CSHARP-005 (SQL)
- AAK-TAINT-CSHARP-006 (deserialization and loading by name)

## Go

There is no number for Go yet. Held until there is:

- AAK-TAINT-GO-001 (command)
- AAK-TAINT-GO-003 (file path)
- AAK-TAINT-GO-004 (outbound URL)
- AAK-TAINT-GO-005 (SQL)

## Rust

The Rust data-flow arm (`_taint/_rust.py`, asked first by `rust_pattern_scan`)
reports under AAK-TAINT-001, -003, -004 and -005, which gate: it replaces the
Rust pattern arm on the same ids, as the TypeScript arm did. Its precision
belongs on this page with the rest of the corpus; if it is under the bar, the
Rust arm moves behind ids of its own and into `HELD` in the change that
publishes the number.
## Ruby

There is no number for Ruby yet. Held until there is:

- AAK-TAINT-RUBY-001 (command)
- AAK-TAINT-RUBY-002 (evaluation, loading and calls by name)
- AAK-TAINT-RUBY-003 (file path)
- AAK-TAINT-RUBY-004 (outbound URL)
- AAK-TAINT-RUBY-005 (SQL)

## PHP

There is no number for PHP yet. Held until there is:

- AAK-TAINT-PHP-001 (command)
- AAK-TAINT-PHP-002 (evaluation, inclusion and calls by name)
- AAK-TAINT-PHP-003 (file path)
- AAK-TAINT-PHP-004 (outbound URL)
- AAK-TAINT-PHP-005 (SQL)

## Swift

There is no number for Swift yet. Its rules come from a pattern arm alone (no
Swift grammar loads on Python 3.9), so the number, when it comes, measures
line patterns, not data flow. Held until there is:

- AAK-TAINT-SWIFT-001 (command)
- AAK-TAINT-SWIFT-002 (evaluation and loading)
- AAK-TAINT-SWIFT-003 (file path)
- AAK-TAINT-SWIFT-004 (outbound URL)
- AAK-TAINT-SWIFT-005 (SQL)
