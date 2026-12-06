# Code-flow precision for languages new to data flow

The Java, Kotlin and C# data-flow arms (`agent_audit_kit/scanners/_taint/_jvm.py`
and `_csharp.py`, run by the `jvm_taint` and `csharp_taint` scanners) report
under rule ids of their own, so they can stay out of a build's gate until their
precision is measured on code nobody wrote for a test. This page is where that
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
`WithCallToolHandler`), deduplicated by blob and frozen by repository, commit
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
