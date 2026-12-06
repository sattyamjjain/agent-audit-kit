# Other clients' hook files: reach and precision

**Status (2026-12-06): reach measured offline; precision not measured.** No hook
file of any client other than Claude Code was in the corpora on disk, so every
client's precision waits on a sampled, hand-adjudicated set (the plan and the
decision rule are below, written before any verdict).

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

## Not measured

Precision for any client. It needs hook files people commit, which only code
search finds (network), and a person's verdicts:

- **Sample.** Up to 150 files each of `.cursor/hooks.json`, `.github/hooks/*.json`,
  `.codex/hooks.json`, `.gemini/settings.json` with a `hooks` key and
  `.kiro/hooks/*.json`, and every `.devin/hooks.v1.json`, `.windsurf/hooks.json`,
  `.kiro/hooks/*.kiro.hook` and `.clinerules/hooks/*` code search returns up to
  the same 150. Exact-path filter on each result (code search's `path:` matches
  loosely), deduplicated by blob SHA, every sample drawn before any is scanned,
  files kept under `$XDG_CACHE_HOME/agent-audit-kit/hook-files/<client>/<sha>/`
  in their repository paths and never committed.
- **Scan.** `measure.py --findings` over that cache lists each HIGH or CRITICAL
  finding (file, rule, line) for a blind sheet, without the rule's evidence.
- **Verdicts.** One person per finding, blind to the rule's severity: a true
  positive when the command line does what the rule's title says (reaches the
  network, sends a credential, writes outside the project, encodes or obfuscates
  a payload).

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
