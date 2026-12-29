---
owners: [sattyamjjain]
last_verified: 2026-12-28
---
# Scanners

The detectors. Each scanner module reads files offline and reports findings under rule ids from the registry.
Sattyam's standing bar: a rule says what it reads and where it stops, a crafted file costs only itself, and no
finding is claimed that the code cannot deliver. The pin and feed scanners have their own pages:
[cve-dispositions](cve-dispositions.md) and [advisory-feeds](advisory-feeds.md).

The code instructions are already written down. Read `agent_audit_kit/scanners/CLAUDE.md` for the scanner
contract, the helpers, the peer imports, the five stand-down passes and the steps to add a scanner. The root
`CLAUDE.md` has the scan data flow. This page holds the rulings behind them, and the traps.

## Hostile input: refuse, never hang, never pass in silence

- A file a reader cannot read safely is refused, and the engine files one INFO `AAK-INTERNAL-SCANNER-FAIL`
  against it. The scan then exits 1 as INCOMPLETE. Non-regular files are skipped in silence. A size cap is
  silent but stated in the rule's limitation, except on an agent client's own file: an MCP config, a hook or
  settings file, a client's approval settings or an instruction file over its reader's cap, or one that does
  not parse as its client parses it, is refused by the scanner that reads it first (`mcp_config`,
  `hook_injection`, `agent_permissions`, `agent_config`, through `_helpers.refuse_unread`), so it never reads
  as a clean result ([why](../decisions/2026-12-20-unread-agent-config-is-incomplete.md)).
- A pathological file is refused and reported rather than left to hang the scan. The first case was a 7.3 KB
  TypeScript file that cost 4.7 s of CPU, growing with the sixth power of its branching
  ([why](../decisions/2026-12-06-refuse-pathological-ts-file.md)).
- One stated exception: `pq_certs` never refuses. A broken test certificate would turn the whole scan
  INCOMPLETE for an INFO rule, so malformed input is skipped and the limitation says so.
- A scanner never calls `json.loads`, `ast.parse` or `yaml.safe_load` directly
  (`test_no_scanner_calls_a_recursive_parser_directly` fails on it). A reader that does its own `stat()` reads
  through `read_text_refusing` and gets a `_STAT_THEN_READ` row in `tests/test_bounded_reads.py`.
- A harness that calls a scanner's `scan()` directly sees no refusals. Wrap it in `collecting_refusals()`.
- `aak scan` has a time budget (`--max-scan-time`, config `max-scan-time`, 1,800 s unless set, 0 for none),
  counted from the first scanner. Once it is spent no scanner starts, and `read_bytes_capped` raises
  `ScanTimeSpent` in the one running, which loses all its findings. Each is one INFO `AAK-INTERNAL-SCANNER-FAIL`
  with `TimeBudget` evidence, so the scan is INCOMPLETE. `ScanTimeSpent` is a `BaseException` so that no
  scanner's `except OSError` or `except Exception` reads it as one bad file. A scanner that reads with
  `Path.read_text`, or spends its time between reads, runs past the budget until its next bounded read.
  `run_scan` itself has no budget unless given one, so `aak score` and the other commands have none
  ([why](../decisions/2026-12-25-scan-time-budget-per-scan.md)). The 1,800 s default is kept on purpose
  ([why](../decisions/2026-12-25-scan-time-budget-default.md)).

### Caps and bounds

- Every cap added for speed goes into the rule's limitation, with a test that pins it. Two caps
  (`_PY_MAX_NEST`, `_PREFIX_CAP`) once got through two review rounds unstated.
- Check a bound at its exact edge (4,000 and 4,001). On #1029 a 4,000-character window really read 3,999,
  and a bounded read cut a line and read its head as a pattern.
- Before reporting a scanner change, diff its numeric constants against main. A bound main already had is
  not a narrowing.
- Never let a bounded or lossy read feed a write. `aak fix` once rewrote `.gitignore` from a 1 MB scanner
  read and lost the tail of a bigger file. Writers append raw bytes.

### Parser limits that differ by Python

- `ast.parse` segfaults (exit 139, uncatchable) on deep crafted input on CPython 3.9 and 3.10. AAK parses on
  a worker thread with a 256 MB stack, 1 MiB less on Windows so the thread starts there. Test parser changes
  in a subprocess on 3.9 and 3.10.
- The tokenizer refuses more than 200 nested brackets, so deep crafted shapes must chain (`a.b.b`, `f()()`).
  A 200-level factor is still a stall: 70 s at 400 KB once.
- `json.loads` depth is about 990 on 3.9 to 3.11 and about 9,967 on 3.12 and 3.13. A "this file is refused"
  test must not depend on one version's threshold; force the overflow with a monkeypatch.
- `tomllib` is quadratic in a dotted key's parts. AAK screens keys with a linear counter and refuses past 64.
- YAML bounds came from 3,272 real files: nesting 100. A 32-level frontmatter limit (#1025) would have
  refused real Kubernetes CRDs.
- On Python 3.9, `str.find` has no linear worst case. Whole-text key searches go through
  `_helpers.linear_find`.

### Regex and lookup shapes that went quadratic

- Two adjacent optional whitespace runs in one regex.
- `text.count("\n", 0, offset)` per match. Use a line-start index.
- A file-wide regex run once per call site. A WebSocket reader took 5 s for 1,000 calls.
- An optional token before a capture of the same characters: the engine skips the token and captures it.
  Make the token's follower mandatory, and fuzz old against new.
- A regex arm that starts with a group of alternatives loses the first-character skip (7x slower on plain
  text). Give each form its own top-level arm.
- A whole-file match can cross a function's last line. Per-range questions use `_helpers.PatternSpans`.
- Python's `shlex` builds words one character at a time. Use `_launchers.shell_words`.
- Thousands of call sites reaching one shared binding ran 7 to 60 s on a 500 KB file while a per-site cap
  kept the growth test linear. Time such shapes against main and memoize per binding.
- Keep an AST node built on the fly referenced while an id-keyed memo can see it. CPython reuses a freed
  node's id, and verdicts go wrong both ways.

## Proving a reader is linear

Every new reader gets `_SHAPES` rows in `tests/test_stalls_line_lookups.py` before its PR opens. That has
been a condition of every work order since the October hardening waves.

- Size a row so the old or deliberately slow code breaks the bound. The house check allows the larger input
  40 times the smaller's time plus slack, under 5 s, so a quadratic can pass at small sizes. Time the old
  code once at the chosen sizes.
- Keep the large input under 1 MB and under the reader's own cap (512 KB for some readers). An input over the
  cap is skipped and times 0.00 s, which proves nothing.
- Keep rows quiet. Evidence redaction costs about 0.33 s per MiB, so a noisy row measures redaction.
- Put a statement after a crafted trailing comment, or it sits outside the function's AST range.
- CI runners are about 3 to 4 times slower than the maintainer's machine, and the 3.9 and 3.10 legs are the
  slowest. Size rows so the real code stays well under 5 s there.
- The stall helper pauses the garbage collector while it times
  ([why](../decisions/2026-12-10-pause-gc-in-timing-helper.md)).
- Where a YAML parse dominates the large input, stub the parse and time the part that was quadratic.
- Run loop-prone shapes in a child process with a timeout. Pytest here has no timeout plugin and the engine
  has no scanner timeout.
- Never start `tracemalloc` before a timed call; it slowed the pure-Python YAML parse 4 to 5 times. Memory
  bounds use `tracemalloc` in a fresh child, because Linux children inherit the parent's peak RSS.
- After a rebase, re-judge every row against the new main. Each must fail on main by at least 1.4 times its
  bound, or main's own changes may have made it time nothing.
- When two branches append rows to `_SHAPES`, the merge keeps both sets by hand.
- Publish stall figures as CPU time and note the machine's load. Other sessions can push load to 15 to 60
  and inflate CPU time by up to 60 percent. A stall that only ever existed on a branch does not go in the
  CHANGELOG; state the property instead.
- A local re-sweep harness re-runs every known crafted input. Run it on each release candidate, 3.12 then
  3.9. A refusal that exceeds its CPU bound counts as a stall, not a refusal.

### Reviewing a new reader for stalls

Grep for per-item rescans (`[i+1:]`, `.find` from every position), re-slicing in loops, string accumulation
and shared text re-read per item. Rewrite as one pass, prove equivalence with a differential fuzz, add rows,
then mutation-check. The GitHub secret-dump reader (#1121) hid four stalls of 16 to 22 s that showed up only
as a 0.8 percent CI overrun on an existing row. After any recursion fix, re-time the shapes that used to crash:
a crash that stopped a scan early looked fast, and removing one exposed a 120 s quadratic walk. Run a stall
repro through every registered scanner, not only the one named; siblings usually stall on the same file.

## One parse per scan

The scanners run one after another, and each reads every Python file again, so a project's files were each
parsed and walked about 20 times. Inside `run_scan`'s scanner loop (`_helpers.sharing_parses`):

- `parse_python` returns the tree it built before for the same source. The key is the source itself, text
  and bytes apart, not the path: a file changed between two reads, or text a scanner built, never gets
  another's tree. A refused or broken source is never kept.
- The trees are kept in the order they are first parsed until their nodes reach `SHARED_TREE_MAX_NODES`
  (1,000,000, about 250 MiB on 3.12), and then no more. It is not an LRU: every scanner reads every file in
  the same order, so an LRU smaller than the project misses every time. A larger project saves on its first
  files only ([why](../decisions/2026-12-25-one-parse-per-scan.md)). Past the budget each scanner parses
  the rest itself, as before: the findings are the same and nothing reports it. The 1,000,000 default is
  kept on purpose ([why](../decisions/2026-12-25-node-budget-default.md)).
- A shared tree is never changed. `tests/test_shared_parses.py` runs every scanner over each Python fixture
  tree and fails on a node one changes; the only attribute allowed is `_aak_chain_ends`, a memo of its own
  subtree. A scanner that must change a tree copies it first.
- Walk with `_helpers.walk_nodes`, never `ast.walk`: for a shared tree it returns the node list built once,
  in `ast.walk`'s order. A test fails on `ast.walk` in a scanner.
- A path below the root is `relative_posix(path, root)`, and `_parts_below` takes the same text path.
  pathlib's `relative_to` cost about 100 microseconds a call under a deep root. The text path answers
  only for two POSIX paths of one class and otherwise asks pathlib, and `tests/test_skip_dirs.py` holds it
  to pathlib over every pair of spellings.

## Mutation checks

The house habit, which Sattyam's orders and the lead's reviews both hold to: break each new guard one at a
time and confirm a test fails. Report counts ("34 guards broken, 33 fail a test") and show any survivor is
redundant. Before trusting new tests, swap in main's version of the scanner and confirm they fail without the
fix. The lead checks a lane's commit against each condition it set, rather than trusting the report.

## Stand-down passes: one fact, one finding

The passes and their mechanics are in `agent_audit_kit/scanners/CLAUDE.md`. The rulings behind them:

- AAK-MCP-007 stands down for AAK-SUPPLY-001 on the same launch
  ([why](../decisions/2026-10-15-supply-001-medium-and-mcp-007-stands-down.md)). Since early November, both also stand down for
  AAK-MALICIOUS-RELEASE-002 and AAK-KNOWN-VULN-003 on the same launch: one launch, one finding.
- A feed finding stands down only where another rule's finding names the same CVE on the same line of the
  same file, at or above its severity. The engine compares findings; it does not use a list of pinned CVEs
  ([why](../decisions/2026-12-25-feed-advisory-rated-low-reports-low.md)). A feed finding that names
  several advisories of one release loses each on those terms and is written again from the rest, read off
  its `known_vulns.feed_group`, not its text ([why](../decisions/2026-12-25-one-feed-finding-per-release.md)). A MEDIUM feed finding whose advisories all score below 4.0 counts as LOW there, and a feed finding on an advisory its source rates LOW is LOW. So a
  KEV-listed CRITICAL stands beside a HIGH pin on the same line; see [advisory-feeds](advisory-feeds.md).
- AAK-SECRET-007 stands down for AAK-MCP-003 on the same server env literal
  ([why](../decisions/2026-12-09-secret-007-stands-down-for-mcp-003.md)).
- Every pass runs after `--rules`, `--exclude-rules` and `ignore_paths`, and only for a finding at or above the
  dropped one's severity. That keeps a `--severity` floor from hiding the flaw.
- A held rule's finding stands down only findings that fail no build either. A gating finding stays when its
  only coverers are held, so a hold never moves another rule's finding out of the gate
  ([why](../decisions/2026-12-20-a-held-rule-stands-no-gating-rule-down.md)).
- The passes parse evidence text. Rewording a rule's evidence can stop a pass from matching.
- The rules on what an MCP server does while it runs (`NOT_IN_TEST_FILES_RULES`) read no test or fixture file.
  The secret and personal-data rules do, one severity lower: a real key pasted in a test is still a leak
  ([why](../decisions/2026-12-26-server-behaviour-rules-skip-test-files.md)).

## Taint analysis

Python taint reads the AST. TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP use the
tree-sitter engine in `scanners/_taint/` when the `taint` extra is installed, and regex sink patterns otherwise.
Swift has patterns only: no Swift grammar is both loadable and of known provenance. Go has no fallback.

- With the grammar installed, data-flow findings replace the regex findings for the same sink
  ([why](../decisions/2026-12-06-data-flow-replaces-regex-for-same-sink.md)).
- An AAK-TAINT-001 pattern finding (TypeScript, JavaScript or Rust, with or without the grammar) is HIGH, and
  a data-flow one CRITICAL. The TypeScript and JavaScript pattern arm skips a `child_process` call whose command
  and arguments are written out in full (`spawnSync("docker", ["info"])`)
  ([why](../decisions/2026-12-25-taint-001-pattern-findings-report-high.md)), or are paths built from the
  module's own location by `path`, `url` or `new URL`
  ([why](../decisions/2026-12-25-ts-pattern-constant-paths-are-fixed.md)).
- New-language arms do not gate a build until their precision is measured
  ([why](../decisions/2026-12-06-precision-bars-before-a-held-rule-gates.md)). The TypeScript and Rust data-flow
  arms gate, because they replaced regex arms that already gated
  ([why](../decisions/2026-12-06-ts-and-rust-data-flow-arms-gate.md)).
- AAK-TAINT-001's Rust arm reads a shell's options as the TypeScript arm does, but keeps the readings the
  TypeScript arm drops where the finding cannot be shown wrong: through `env`, a non-literal before `-c`, every
  argument after a non-literal script, and the operands of a literal script unless it passes them only to data
  commands ([why](../decisions/2026-12-26-rust-shell-reading-keeps-what-cannot-be-shown-wrong.md)).
- A Rust `unsafe` block alone no longer fires AAK-TAINT-002
  ([why](../decisions/2026-12-06-drop-rust-unsafe-blanket-arm.md)).
- AAK-TAINT-002's skip is straight-line; a path-sensitive version was rejected
  ([why](../decisions/2026-10-17-taint-002-straight-line-skip.md)).
- AAK-TAINT-005 reads SQL a Python tool builds from its caller's text at MEDIUM, because it was
  right in 5 of 8 on a fresh sample, under the 80% bar a gating finding needs
  ([why](../decisions/2026-12-29-built-sql-reports-at-medium.md)). Do not raise it to HIGH or widen it (a
  `PRAGMA`, a typed number, a query built in a variable, a name the tool looked up first) without a new one.
- The `taint` extra's tree-sitter floor differs on Python 3.9
  ([why](../decisions/2026-12-07-taint-extra-tree-sitter-floors.md)). At each release cut, fresh installs are
  tested and the floor raised if a grammar fails to load.
- AAK-MCP-HEADER-CLASS-001 follows state across files, beyond the call-only index its order asked for
  ([why](../decisions/2026-12-04-header-class-follows-state-across-files.md)).
- Two workers editing the taint package at once keep engine changes additive, so their picks merge cleanly.
- In the TypeScript pattern arm, `createServer` makes a file an MCP server only beside an SDK server import,
  a registered tool or a `CallToolRequestSchema` handler; alone it is Node's
  ([why](../decisions/2026-12-25-ts-pattern-gate-create-server-needs-mcp-marker.md)). The class name counts
  alone only as `McpServer` or `MCPServer`, another case only beside those markers, and an import of SDK
  2.x's `@modelcontextprotocol/server`, its HTTP middleware packages or `server-legacy` is one of them
  ([why](../decisions/2026-12-25-ts-pattern-gate-sdk-2-packages-are-server-modules.md)).
- The Python tool-entry shapes added in December (OpenAI Agents, Pydantic AI, ADK, LlamaIndex, DSPy) have
  fixtures but no real-sample precision number yet. That waits on Sattyam's verdict sheets.

## Detection rulings that look wrong but are deliberate

- AAK-GIT-CONFIG-EXEC-001 never runs git on the scanned tree, reports a filter or diff driver only where
  an attributes line applies it, and is CRITICAL only outside the project's own git directory
  ([why](../decisions/2026-12-18-git-config-read-without-running-git.md)).
- A Host allow-list on a mounted MCP sub-app does not clear AAK-DNS-REBIND-003
  ([why](../decisions/2026-11-20-sub-app-allow-list-does-not-clear-dns-rebind-003.md)).
- AAK-DNS-REBIND-003 was not weakened when header-trust detection came. AAK-HOST-GATE-001 reports a loopback
  gate decided by a client-written header. `req.ip` does not clear it, because Express derives it from
  X-Forwarded-For. A peer read that is only a header fallback does not clear it either
  ([why](../decisions/2026-12-02-host-gate-separate-from-dns-rebind-003.md)).
- An auth marker inside a prefix-scoped middleware no longer clears AAK-MCP-HTTP-NOAUTH-SERVER-001 when an MCP
  route lies outside the prefix ([why](../decisions/2026-12-02-prefix-scoped-auth-does-not-clear-noauth.md)).
- A Toolbox tool's `authRequired` is judged from its tools file, beside the version pin: CRITICAL on an affected
  stated release, HIGH when none is stated, silent on `useClientOAuth: true` or stdio-only launches
  ([why](../decisions/2026-12-15-toolbox-authrequired-is-read-from-the-tools-file.md)).
- A Claude Code plugin's language servers and monitors are hook commands: the command each starts is judged
  by AAK-HOOK-001 to -003, -005, -006, -008 and -009, never AAK-HOOK-004, where Claude Code reads it
  ([why](../decisions/2026-12-14-plugin-language-servers-and-monitors-are-hook-commands.md)).
- A missing Python hook script is LOW AAK-HOOK-MISSING-BLOCKS-001, not a fail-open finding: Python exits 2,
  which a PreToolUse hook reads as block ([why](../decisions/2026-12-03-missing-python-hook-is-low.md)).
  Measured exit codes for a missing script: Python and `uv run` exit 2; node, bun, deno and tsx exit 1; bash
  and zsh exit 127; `sh` is bash on macOS and dash on Debian, so the finding names both.
- AAK-TRUST-010 never reports Claude Code's own protection-off variables in a settings `env`
  ([why](../decisions/2026-11-30-trust-010-skips-claude-code-own-vars.md)), and reports other tools' hook-off
  settings only at the values their docs say turn hooks off
  ([why](../decisions/2026-12-02-trust-010-only-documented-hook-off-values.md)).
- `defaultMode: bypassPermissions` in a project or local Claude Code settings file is MEDIUM, one level below
  the user file's ([why](../decisions/2026-12-06-project-bypass-permissions-medium.md)).
- AAK-PQC-CERT-001 stands down on self-signed localhost certificates and vendored root bundles
  ([why](../decisions/2026-12-05-pqc-cert-001-skips-local-and-vendored-roots.md)).
- Where a client's docs disagree on whether a file loads, the rule reports at full severity and states the doubt
  ([why](../decisions/2026-12-06-report-and-state-uncertainty-when-client-docs-disagree.md)).
- AAK-DB-DEFAULT-CRED-001 reads a compose `${VAR:-x}` or `${VAR-x}` as `x`, since Compose uses it whenever `VAR`
  is unset, and does not judge `${VAR}`, `$VAR` or `${VAR:?message}`. It reports an empty password only where the
  image starts with one (MySQL's and MariaDB's root with the allow-empty switch set), never for Postgres, which
  refuses it ([why](../decisions/2026-12-13-compose-default-credentials-get-a-class-rule.md)).
- AAK-AUTH-PLACEHOLDER-KEY-001 reports only words that announce a placeholder (replace-me, changeme), never
  `secret` or `password`, which stay with AAK-MCP-NOAUTH-DEFAULT; it never reads a template env file
  (`*.example` and the like) or a function body, and reports an env file once, from its strongest compose
  loader ([why](../decisions/2026-12-19-placeholder-key-reads-fallbacks-and-loaded-env-files.md)).
  AAK-MCP-NOAUTH-DEFAULT reads `.env` and `.env.*` through `_helpers.is_env_file_name` and skips the same
  templates (`_helpers.ENV_TEMPLATE_SUFFIXES`): a file kept by `path.suffix` alone never sees `.env`.
- AAK-INDIA-PII-001 reads no 12-digit run inside a UUID, and no grouped run that another number joins
  by a space or a hyphen (a `/proc/<pid>/stat` line), as an Aadhaar number; an Aadhaar number written
  there is missed, and the limitation says so
  ([why](../decisions/2026-12-25-aadhaar-not-read-inside-a-uuid-or-a-number-row.md)).
- AAK-MCP-STDIO-CMD-INJ-001 and -002 read an environment variable as network input only in a file that
  writes the environment from one of the rules' sources; a variable a deployment or CI job sets from a
  request is missed, and both limitations say so ([why](../decisions/2026-12-25-an-env-var-is-not-network-input.md)).
- AAK-SECRET-004 leaves a connection URL alone when its host has no dot. That is a compose service such as
  `@postgres:5432`, and on a sample of public files those were half the arm's findings, all of them local
  development passwords.

## Reading client files the same way everywhere

Silent misreads looked like clean passes, again and again. Before #1294 the same MCP config got 7, 6 or 5
findings depending on its folder. About 14 percent of real `.vscode/mcp.json` files are JSONC, which every
scanner skipped until #991. In October 2026 AAK read hooks in only 4 of 159 real `.claude/settings.json` files,
because 155 used the documented matcher-group shape. Goose's YAML was parsed as JSON and never read. A
Registry `server.json` argument with no value shifted the docker command line and made a tagged image read as
`latest`. The fix each time was one shared reader and a parity test. A new client path is a row of the surface
table; see [machine-discovery](machine-discovery.md).

Do not widen which `.md` instruction files a rule reads without measuring it first. It moves the published
false-positive benchmark ([benchmarks-and-research](benchmarks-and-research.md)).

A value is a reference only where its client resolves it. Gemini CLI resolves a bare `$NAME` as it does
`${NAME}` in every string of its `settings.json` and a `gemini-extension.json`. So AAK-SECRET-007 and
AAK-MCP-003 read a value that is wholly one `$NAME` as a reference there (`_mcp_dialects.bare_reference`).
In other clients' files they do not, until that client's source shows it resolves one
([why](../decisions/2026-12-25-gemini-bare-env-name-is-a-reference.md)).

A key written as the fallback of a `${NAME:-default}` is a literal: Claude Code and Gemini CLI use it
whenever `NAME` is unset, and it is in the file whichever client reads it. Both rules report such a
default only when it reads as a key (`secret_exposure.key_fallback`: 16 characters or more of key
characters, a letter and a digit, neither filler nor a placeholder), a higher bar than a literal's, so
`${KEY:-changeme}` stays quiet ([why](../decisions/2026-12-25-a-key-in-an-env-fallback-is-a-literal.md)).

Blank JS and TS comments with `_helpers.blank_js_comments`, never with a pair of regexes: a pair takes the
`/*` inside `*/*` for an opener, and OpenCOOP's open listener went with the comment (CVE-2026-160567). Pass
`squeeze=True` where a pattern looks a bounded number of characters ahead, or a long comment uses that reach
up. The reader is for JS only: a Rust lifetime (`'a`) opens a string in it, so the scanners that read Rust,
Go or `#` lines too keep their own.

## The self-scan

The rule: AAK's scan of its own head must match main's, up to line shifts. Noise findings land in the
Security tab and in every before-and-after comparison.

- CI's self-scan (`.github/workflows/self-scan.yml`) fails only on CRITICAL, with a LOW floor. It ignores
  tests, docs, benchmarks, examples, `CLAUDE.md`, `rules.json`, the registry, `agent_audit_kit/data` and four
  scanner files. It does read `CHANGELOG.md` and `README.md`: a CHANGELOG line quoting a rule's trigger phrase
  fired a CRITICAL in October 2026. A HIGH passes the gate but opens a code-scanning alert on merge.
- `CHANGELOG.md` and `agent_audit_kit/rules/builtin.py` are both past 512 KB, so the 512 KB-capped scanners skip
  them. That is not a regression.
- `.claude/rules/**/*.md` files, these path rules included, are read as scoped instruction files. Their
  findings report at INFO while that family is measured.
- Method: scan a `git archive` copy of the head and one of main from a neutral directory, with `PYTHONPATH` set
  to each, an empty `HOME`, and JSON output. Diff the (rule, file, line) sets. Anything but a pure line shift is
  a new finding to reword. A count a brief states may not reproduce; what matters is that both sets match.
- Words in AAK's own comments, docstrings, variable names and test strings fire its rules. Known cases: the
  FastMCP name beside an MCP path with no rate-limit word; MCP session header names; the Model Context Protocol
  package scope near a fetch helper taking a URL; a task-store class name; a SQL copy-to-program statement; a
  constant whose name holds KEY, TOKEN or SECRET and whose value is a regex; a bearer header with a literal; a
  quoted every-interface bind; an OpenSSL config file name in stall rows. Build such strings from pieces at
  run time, and rename the constants.
- AAK's own registry entry and plugin manifests carry accepted MEDIUM findings with no waiver
  ([why](../decisions/2026-12-06-accept-own-medium-self-scan-findings.md)).

## Evidence wording and the redactor

`Finding` masks credential-looking values in evidence as they are set (#980). The masker reads shapes, so
evidence written as a key, a colon and a value can be masked even when it is not a secret. It masked
`id-token: write` and "credential: any", and message text quoting a password variable or a curl user option.
A compose fallback under a password variable (`${PG_PASSWORD:-letta}`) reads as an assignment and is
masked too, so AAK-DB-DEFAULT-CRED-001 names the fallback apart from it (`${PG_PASSWORD:-...}`, then the value).
Word evidence without those shapes and check it through `redact_evidence`. A narrow fix in #1060 keeps a
lone short word after a file-named key, so a refusal reason for a file ending `credentials.json` reads whole.

## Integration traps

- The engine skips a scanner that fails to import, so a stack once ran with one scanner missing. Integrators
  load the registry strictly after every pick ([why](../decisions/2026-12-06-strict-registry-after-every-pick.md)).
- Two registration positions are pinned by tests: `pq_certs` right after `a2a_protocol`, and
  `mcp_schema_ref_fetch` right after `mcp_header_class`. A new scanner goes where the tests expect; when #83's
  `a2a_code` broke the first, it moved rather than the test.
- `scanners/CLAUDE.md` lists the private peer imports and the scanners taking each kwarg. A new peer import
  or kwarg needs a line there. That file is already about 30,000 characters; check it with `wc -m` before
  growing it, since past Claude Code's per-file limit only its start loads.
- Finding order once depended on the hash seed (fixed in #1043). On older branches pin `PYTHONHASHSEED`.
- `ast` column offsets are UTF-8 byte offsets; the listener-route reader uses line ranges instead.
- Before 3.12, `ast.unparse` rewrites f-string expressions by depth. Test such assumptions on every CI Python.
- PyYAML reads a bare `on:` key as boolean True. Workflow readers read both keys.
- `Optional[` anywhere in `agent_audit_kit/`, strings and docstrings included, fails
  `tests/test_no_optional_annotations.py`.
- On 3.9, `write_text(newline=)` crashes, and mypy reads a comment line starting `# type:` as a type comment.
- Check a premise against CPython's source before writing a rule on it. `ipaddress.is_private` unwraps
  IPv4-mapped addresses on every CPython from 3.9.0 to 3.13.11; only `ip in ip_network(...)` is the bypass.
- Never vendor third-party source. Re-run a rule against a project's real vulnerable source locally, put the
  result in the PR, and write fixtures fresh. Never commit a private key; generate keys at test time.
- Workflow attack fixtures live only under `tests/fixtures/`, never in the repo's own workflows.
- A broken `pyproject.toml` anywhere under a linted path fails ruff. Prove such a limitation in `tmp_path`.
- The bundled example skill fixtures load as live skills when Claude Code opens the repo.

## If you are changing this

- Run the stall rows, a mutation check and the archive self-scan diff before opening the PR. CI is about four
  times slower than local, so a row near its bound will fail there.
- A rule that reads more `.md` files, or changes a guard a published number ran through, must re-measure that
  number on the final head from a `git archive` copy.
- Ask Sattyam before skipping test paths in a scanner. No scanner skips them today, and that is an open
  policy question, not a guard to add quietly. The engine reports secret and personal-data findings on a
  test or fixture path one level lower, after the stand-down passes ([rule-registry](rule-registry.md));
  that keeps every finding.
- Ask before un-holding a new-language taint arm or any held rule; the precision bars are recorded rulings.
- A detection departure from a work order is allowed when the order's shape would miss the CVE's own code,
  but the PR body must say where and why.
