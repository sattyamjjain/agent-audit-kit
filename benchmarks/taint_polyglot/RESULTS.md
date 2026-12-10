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

## Decision rule (pre-registered)

Written on 2026-12-09, before the sample below was drawn and before any verdict. An
import of verdicts records this section's hash (`sample.py import-verdicts`,
`benchmarks/adjudication.py` `section_sha256`), so it cannot be fitted to the verdicts
afterwards.

1. One person judges each finding on the blind sheet, which shows the file, the
   matched line and the rule's id and title, and nothing of the rule's evidence or
   severity. A finding is a true positive when a value the tool's caller sends (a tool
   argument) reaches the sink the rule's title names, with nothing between them that
   confines it (an allow-list, a check against a fixed base directory, a parameterised
   query, a fixed host); a false positive when it does not; ambiguous when the file
   does not decide it.
2. Per rule, precision is true positives over every adjudicated finding of that rule,
   ambiguous verdicts counted against it, as a point estimate with its Wilson 95%
   interval.
3. A rule leaves `HELD` when it has 30 or more adjudicated findings and the interval's
   lower bound is at least 60% (the bar above), in the change that publishes its
   number here.
4. A rule with fewer than 30 adjudicated findings stays held, its count the reason,
   until a larger sample reaches 30. A rule under the bar stays held until its matcher
   is fixed and the same sample re-measured.
5. Where a language's findings pass 200, the sheet holds a seeded uniform sample of
   200 of them, and each rule's precision is estimated from the findings of it the
   sheet holds.

## Method

The sample was drawn on 2026-12-09, after the decision rule above, by `sample.py`
with `benchmarks/code_search_sample.py`. `manifest.json` pins every file by
repository, commit, git blob SHA and SHA-256. A finding here may be a vulnerability
in someone else's MCP server, so this sample names none in the repository, as the
disclosure ledger requires (`benchmarks/disclosure_ledger.json`: a server's rule ids
are published only after a private notice and its wait, or a fix). `sample.json`
holds the counts, the SHA-256 of the full entry list and an index of opaque finding
ids with their language and rule; the entries themselves (repository, path, line,
rule, evidence hash) stay in the user cache beside the pinned files
(`sample-entries.json`), and `verdicts.json` will keep finding ids and verdict codes,
the notes staying in the cache too.

- **Search.** GitHub code search (REST, best match, forks excluded) for each handler
  shape the arms read, one to five pages of 100 a query (`sample.py` `QUERIES`):
  mcp-go's and the MCP Go SDK's `AddTool` beside their imports; Spring AI's and
  LangChain4j's `@Tool` imports, `McpTool` and `SyncToolSpecification` in Java; the
  Kotlin SDK's `addTool`, Spring AI's and LangChain4j's `@Tool` in Kotlin;
  `McpServerTool`, `KernelFunction` and `WithCallToolHandler` in C#; `MCP::Tool`,
  `FastMcp::Tool`, `define_tool` and `ActionTool::Base` in Ruby; `McpTool`, `addTool`
  beside `mcp`, and `Laravel\Mcp` in PHP; `withMethodHandler` beside `CallTool` in
  Swift. Code search returns at most 1,000 results a query, best match first, so the
  sample is the best-matched part of each shape, not a uniform draw from all of it.
- **Selection.** A hit is kept when its suffix is its language's, and it is not under
  a test, spec or fixture folder, not named as a test, not under a folder the scanner
  skips (`SKIP_DIRS`, `bin/`, `obj/`, `.build/`, `Pods/`, ...) and not in a copy of
  this repository (`sample.py` `keep`); then deduplicated by blob SHA, at most 5 files
  of one repository a language, each cut in an order drawn from a hash of each hit
  (seed `aak-taint-polyglot/2026-12-09`). What each cut dropped is in `manifest.json`
  (`dropped`).
- **Pins and cache.** Each file was fetched at the hit's commit and refused unless its
  git blob SHA was the hit's; 3 hits whose file no longer resolved (HTTP 404) were left
  out. Contents live only in
  `$XDG_CACHE_HOME/agent-audit-kit/taint-polyglot/<language>/<owner>__<repo>/`, never
  in a commit.
- **Scan.** Each repository's pinned files of one language, staged alone in their
  repository paths, through `engine.run_scan` with only that language's scanner
  module (`jvm_taint`, `csharp_taint`, `go_taint`, `ruby_php_swift_sinks`), against
  the committed feed snapshot, with the tree-sitter grammars loaded. Every finding of
  a held rule is a sheet row, up to 200 a language (no language passed 200).

| Language | Files pinned | Repositories | Findings of held rules (sheet rows) | By rule |
|---|---:|---:|---:|---|
| Java | 968 | 775 | 56 | JVM-003 41, JVM-001 6, JVM-005 6, JVM-004 2, JVM-006 1 |
| Kotlin | 516 | 291 | 36 | JVM-003 17, JVM-001 10, JVM-004 6, JVM-005 3 |
| C# | 675 | 548 | 100 | CSHARP-003 71, CSHARP-004 19, CSHARP-005 9, CSHARP-001 1 |
| Go | 682 | 605 | 19 | GO-003 18, GO-005 1 |
| Ruby | 340 | 195 | 8 | RUBY-003 3, RUBY-001 2, RUBY-002 2, RUBY-005 1 |
| PHP | 526 | 361 | 0 | |
| Swift | 236 | 225 | 3 | SWIFT-003 3 |
| All | 3,943 | | 222 | |

Under the decision rule, a rule needs 30 adjudicated findings. Before any verdict,
only AAK-TAINT-CSHARP-003 (71) and AAK-TAINT-JVM-003 (58, Java and Kotlin together)
have that many rows; every other held rule stays held on its count whatever the
verdicts say, and AAK-TAINT-CSHARP-006, -GO-001, -GO-004, -RUBY-004, every PHP rule
and AAK-TAINT-SWIFT-001, -002, -004 and -005 had no finding at all. In PHP, 419 of
the 526 files carry a marker the PHP arm reads; for 285 of them the engine recognised
no tool handler, and the other 134 gave no flow. The Go, Ruby, PHP and Swift arms
need a larger or differently sliced search (code search stops at 1,000 results a
query) before any of their rules can reach 30.

The sheet shows the file, the matched line with three lines either side, a link at the
pinned commit and the rule's id and title; not its severity, evidence or message.

```bash
# network, once: search, select, pin (refuses to replace manifest.json without --redraw)
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py draw
# network: refill the cache from manifest.json, verifying every SHA-256
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py fetch
# offline: re-derive sample.json and the cached entries (--check compares the digest and
# counts, and says NOT CHECKED without the cache)
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py scan --write
# the blind sheet from the cached entries, outside the repository or at a path git ignores
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py blind-sheet /outside/taint-arms-blind-sheet.csv
# a filled sheet's verdicts into verdicts.json (all or nothing), then the counts
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py import-verdicts /outside/taint-arms-blind-sheet.csv --rater NAME
PYTHONPATH=. python benchmarks/taint_polyglot/sample.py tally
```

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
