# Other clients' hook files: reach and precision

**Status (2026-12-09): sample drawn and pinned, blind sheet written; verdicts
pending.** On 2026-12-06 no hook file of any client other than Claude Code was in
the corpora on disk (the offline run below). On 2026-12-09 code search drew 992 hook
files of the eight clients (the sample below), and its 51 HIGH or CRITICAL findings
wait on a person's verdicts under the decision rule at the end of this page, written
before the sample was drawn. No client's precision is stated until they are in.

AAK-HOOK-001 to -009 read other clients' hook files since the hook dialect reader
(`agent_audit_kit/scanners/_hook_dialects.py`): Codex, Cursor, GitHub Copilot,
Gemini CLI, Devin, Windsurf, Kiro and Cline, and a Codex plugin's or Gemini CLI
extension's `hooks/hooks.json`. AAK-HOOK-001, -002 and -008 are CRITICAL and -003
and -005 HIGH. Their precision on Claude Code's settings was measured on 159 files
on 2026-10-12 (recorded beside each rule in `hook_injection.py`); this page is the
same check for the files they reach now.

## Offline run

`PYTHONPATH=. python benchmarks/hook_files/measure.py ROOT...` takes every
directory below each root as a project root and reads what the dialect reader
would read there. Run on 2026-12-06 over every corpus on disk:

| Corpus | Files | Directories read as project roots | Client hook files found | HIGH or CRITICAL findings |
|---|---:|---:|---:|---:|
| Instruction-file slice cache (`$XDG_CACHE_HOME/agent-audit-kit/fp-instruction-files`, 905 repositories) | 1,445 | 1,844 | 0 | 0 |
| PQ-readiness cache (184 projects, a partial file set each) | 888 | 831 | 0 | 0 |
| MCPTox cache | 1 | 2 | 0 | 0 |
| State of MCP crawl (`benchmarks/data`, `.mcp.json` files) | 748 | 1 | 0 | 0 |

None of these corpora was drawn to hold hook files: the instruction-file slice
holds instruction files, the PQ-readiness cache the files its rules read, the
crawl one MCP config per repository. Zero files is a fact about the corpora, not
a rate.

Claude Code's own files read as before: `hook_injection`, `hook_rce` and
`agent_gates` gave the same 41 findings, field for field, before and after the
change on 1,107 project roots (the 184 PQ-readiness projects, the 905 cached
repositories and 18 directories of `examples/`); on the 945 fixture roots below
`tests/fixtures` none of the 170 earlier findings moved and the 49 added ones are
all on the new dialect fixtures.

## The sample (drawn 2026-12-09)

`sample.py` drew it with `benchmarks/code_search_sample.py`; `manifest.json` pins every
file by repository, commit, git blob SHA and SHA-256, and `sample.json` lists the
findings the sheet holds, keyed by client, repository, path, line and rule with a
SHA-256 of the evidence (no third-party text, no verdict).

- **Search.** GitHub code search (REST, best match, forks excluded), the queries and
  page counts in `sample.py` `QUERIES`, one or more per client file. A Codex plugin's
  or a Gemini CLI extension's `hooks/hooks.json` is found from its manifest
  (`.codex-plugin/plugin.json`, `gemini-extension.json`, three pages each), whose folder
  is then asked for `hooks/hooks.json` at the same commit; the manifest is pinned beside
  it, as `hook_injection` reads the file only at a plugin root it recognises.
- **Selection.** A hit is kept when its path is one of its client's hook rows in
  `surfaces.CLIENTS` at the repository root (a plugin's `hooks/hooks.json` at any depth
  outside `SKIP_DIRS`, a Cline script only with no extension), then deduplicated by blob
  SHA across every client, at most 3 files of one repository a client, and at most 150
  files a client, each cut in an order drawn from a hash of each hit (seed
  `aak-hook-files/2026-12-09`), so the cap does not follow code search's ranking. What
  each cut dropped is in `manifest.json` (`dropped`).
- **Pins and cache.** Each file was fetched at the hit's commit and refused unless its
  git blob SHA was the hit's (none was). Contents live only in
  `$XDG_CACHE_HOME/agent-audit-kit/hook-files/<client>/<owner>__<repo>/`, in their
  repository paths, never in a commit.
- **Scan.** Each repository's pinned files of one client, staged alone, through
  `measure.measure` (the dialect reader and `hook_injection`'s handler checks), against
  the committed feed snapshot. Every HIGH or CRITICAL finding is a sheet row.

| Client | Files pinned | Repositories | Files by kind | CRITICAL findings (-001, -002, -008) | HIGH findings (-003, -005) | Sheet rows |
|---|---:|---:|---|---:|---:|---:|
| Cursor | 150 | 150 | `.cursor/hooks.json` 150 | 0 | 0 | 0 |
| GitHub Copilot | 150 | 143 | `.github/hooks/*.json` 134, `.github/copilot/settings.json` 16 | 18 | 12 | 30 |
| Windsurf | 62 | 62 | `.windsurf/hooks.json` 62 | 7 | 2 | 9 |
| Gemini CLI | 150 | 150 | `.gemini/settings.json` 133, extension `hooks/hooks.json` 17 | 1 | 1 | 2 |
| Kiro | 150 | 127 | `.kiro/hooks/*.json` 72, `.kiro/hooks/*.kiro.hook` 78 | 0 | 0 | 0 |
| Codex | 150 | 149 | `.codex/hooks.json` 86, `.codex/config.toml` 64, plugin `hooks/hooks.json` 20 | 1 | 1 | 2 |
| Devin | 107 | 105 | `.devin/hooks.v1.json` 90, `.devin/config.json` 17 | 4 | 1 | 5 |
| Cline | 73 | 43 | `.clinerules/hooks/*` 73 | 2 | 1 | 3 |
| All | 992 | 897 distinct | | 33 | 18 | 51 |

Windsurf, Devin and Cline gave fewer than 150 files because code search returned
fewer distinct ones (the queries' own totals: 98, 137 and 276 hits). By rule: AAK-HOOK-001
18, -008 15, -003 9, -005 9 (`sample.json`, `findings`). No AAK-HOOK-002 finding.

## Commands

```bash
# network, once: search, select, pin (refuses to replace manifest.json without --redraw)
PYTHONPATH=. python benchmarks/hook_files/sample.py draw
# network: refill the cache from manifest.json, verifying every SHA-256
PYTHONPATH=. python benchmarks/hook_files/sample.py fetch
# offline: re-derive sample.json (--check compares, and says NOT CHECKED without the cache)
PYTHONPATH=. python benchmarks/hook_files/sample.py scan --write
# the blind sheet, outside the repository or at a path git ignores
PYTHONPATH=. python benchmarks/hook_files/sample.py blind-sheet /outside/hook-files-blind-sheet.csv
# a filled sheet's verdicts into verdicts.json (all or nothing), then the counts
PYTHONPATH=. python benchmarks/hook_files/sample.py import-verdicts /outside/hook-files-blind-sheet.csv --rater NAME
PYTHONPATH=. python benchmarks/hook_files/sample.py tally
```

The sheet shows the file, the matched line with three lines either side, a link at the
pinned commit and the rule's id and title; not its severity, evidence or message.
Verdicts: one person per finding, `true_positive` when the command line does what the
rule's title says (reaches the network, sends a credential, writes outside the
project, encodes or obfuscates a payload), `false_positive` when it does not,
`ambiguous` when the file does not decide it.

## Decision rule (pre-registered)

Written on 2026-12-06, before any sample was drawn or verdict given. An import of
verdicts records this section's hash (`benchmarks/adjudication.py`,
`section_sha256`), so it cannot be fitted to the verdicts afterwards.

1. Per client, precision is true positives over all adjudicated CRITICAL findings
   (AAK-HOOK-001, -002 and -008), as a point estimate with its 95% Wilson
   interval. HIGH findings (-003, -005) are adjudicated and reported beside it.
2. A client ships read when its CRITICAL point precision is 80% or more, or when
   its whole sample yields no CRITICAL finding (reported as "0 in N files").
3. A client below 80% is held: its id goes into `surfaces.HOOK_PRECISION_HELD` in
   the commit that records its numbers here, its rows then name no reader, and it
   returns once the matcher is fixed and the same sample re-measured.
4. A client with no verdicts when the build's final merge is cut is held the same
   way, with "precision not measured" as the reason on this page.
5. Windsurf's and Kiro's legacy rows, whose shapes come from secondary sources,
   take the same rule.
