# TypeScript and JavaScript data flow

AAK-TAINT-001 to -005 report a tool argument that reaches a dangerous sink:
a shell command, `eval`, a file path, a URL or a SQL query. In Python an AST
pass decides them (`scanners/taint_analysis.py`). In TypeScript and JavaScript
a tree-sitter engine does (`scanners/_taint/`), when its grammar is installed.

## Installing it

```bash
pip install "agent-audit-kit[taint]"
```

The extra adds `tree-sitter` (0.23 or later) and `tree-sitter-typescript`
(0.23 or later), both prebuilt wheels. The Docker image installs it, and so
does the GitHub Action, which runs that image; it added 6.6 MB to the image.

Without it, the TypeScript and JavaScript arms fall back to sink patterns:
every `eval(`, `child_process.exec(` or interpolated `.query(` in a file that
looks like an MCP server is reported, whether or not a tool argument reaches
it. Each finding says which arm ran, and so does the scan (below).

## Sources: what counts as a tool argument

A file is parsed only when it holds a registration the engine looks for. The
handler may be written inline, or named as a function or `this.<method>` the
same file defines (`.bind(this)` included).

| Framework | Registration | Source |
|---|---|---|
| MCP TypeScript SDK | `server.registerTool(name, config, handler)` | the handler's first parameter, when `config` declares an `inputSchema` |
| MCP TypeScript SDK | `server.tool(name, [description], schema, [annotations], handler)` | the handler's first parameter, when a schema sits before it |
| MCP TypeScript SDK, low level | `server.setRequestHandler(CallToolRequestSchema, handler)` | `request.params.arguments` only, not the tool name |
| MCP TypeScript SDK, resources | `server.registerResource(name, new ResourceTemplate(...), meta, handler)`, `server.resource(name, template, handler)` | the handler's second parameter, the template's variables |
| FastMCP | `server.addTool({ execute })` | `execute`'s first parameter |
| Vercel AI SDK | `tool({ execute })`, `tool` imported from `ai` | `execute`'s first parameter |
| OpenAI Agents JS | `tool({ execute })`, `tool` imported from `@openai/agents` | `execute`'s first parameter |
| Mastra | `createTool({ execute })` from `@mastra/core` | the whole first parameter (v1 `inputData`, pre-v1 `{ context }`) |
| LangChain.js | `tool(fn, { schema })` from `@langchain/core/tools`; `new DynamicStructuredTool({ func })`, `new DynamicTool({ func })` | `fn`'s or `func`'s first parameter |
| Genkit | `ai.defineTool(config, fn)` | `fn`'s first parameter |
| any other package | `createTool({ execute })`, `defineTool(config, fn)` | the handler's first parameter |

`server.tool(name, handler)` with no schema, and `registerTool` with no
`inputSchema`, hand the handler only the request context, so nothing in them
is a source.

## Sinks

Sinks are resolved through the file's own imports: `import`, `require`,
`await import`, TypeScript's `import x = require(...)`, a `node:` prefix, a
name destructured from a module or assigned from one, and `promisify(...)` of
one.

| Rule | Sinks |
|---|---|
| AAK-TAINT-001 | `child_process` `exec` and `execSync` (the command); `spawn`, `spawnSync`, `execFile`, `execFileSync` (the command, or any argument when an option sets `shell`); execa and shelljs command calls; `Bun.spawn`'s first element |
| AAK-TAINT-002 | `eval`, `Function` (called or constructed), `vm`'s run and compile calls, `new vm.Script`, a string passed to `setTimeout` or `setInterval` |
| AAK-TAINT-003 | the path of an `fs`, `fs/promises` or `fs-extra` read, write, append, open, stream, unlink, remove, rename, mkdir, truncate, link or copy call, through `path.join` and `path.resolve` too |
| AAK-TAINT-004 | the URL of `fetch`, axios, `http` and `https` `get` and `request`, got, ky and undici, or the `url`, `baseURL`, `host` or `hostname` of an options object |
| AAK-TAINT-005 | SQL built from the argument by interpolation or concatenation reaching `.query`, `.execute` or `.raw`; the argument in any form reaching Prisma's `$queryRawUnsafe` or `$executeRawUnsafe` or postgres.js's `sql.unsafe` |

What clears a value on its way:

- `Number`, `parseInt`, `parseFloat`, `Boolean` and `Math.*` clear it for every sink.
- `path.basename` clears it for paths; `shell-quote`'s `quote` for shell commands.
- A `startsWith` check on the variable a file call is given, or a call whose name says it checks containment (`isPathWithinAllowedDirectories`), in an `if` condition earlier in the same block, clears it for that call. The check is placed by position, so a call in the branch the check rejects is not reported either.
- A URL whose host is fixed before the argument (`https://api.example.com/users/${id}`, or a base value then `/`, `?` or `#`) only chooses the path, and is not reported.
- A tagged template (`` sql`...${x}` ``, Prisma's `$queryRaw`) passes its values as parameters, and is not reported.

## Scope

The engine follows a tool argument through assignments, destructuring,
member access, template literals, `+`, array and object literals, spread,
`for...of`, string methods, schema `.parse` calls, array callbacks
(`args.files.map((f) => ...)`) and closures written inside the handler. It
follows it into one function or `this` method the same file defines, through
that function's first eight parameters, and back out of it when that function
returns a value built from the parameter.

It does not follow a value kept in a class field or a module-level variable,
passed two calls deep, or passed to or returned from a function another file
defines. Names are matched by spelling, so a variable that once held the
argument still counts after it is reassigned to a constant. A sink reached
through an object's property (`deps.cp.exec`), `module.require` or a local
module that re-exports it is not resolved.

A file with no registration the engine recognises (its handlers registered in
another file, or through a wrapper of the project's own) is read by the
pattern arm instead, and its findings say so.

## Caps

| Cap | Value | Past it |
|---|---|---|
| File size | 1,000,000 bytes | not read by either arm |
| Registrations per file | 2,000 | handlers past the 2,000th are not analysed |
| Syntax nodes per file | 2,000,000 | the file is refused: one INFO AAK-INTERNAL-SCANNER-FAIL for it, and the scan is INCOMPLETE |
| Reading each handler and helper once | four times the file's tree | refused the same way |
| Helper parameters followed | 8 | the rest are not followed |

The engine is linear in the size of the file: each value takes at most one
pass per sink class, and `tests/test_stalls_line_lookups.py` holds crafted
files of up to 0.85 MB to it.

## Which arm ran

Each finding's evidence ends with the path that decided it:

- `[data flow]`: the engine traced it, naming the framework, the tool, and the
  names the argument passed through.
- `[pattern match: install agent-audit-kit[taint] for data-flow analysis]`:
  the grammar is not installed.
- `[pattern match: no tool registration the data-flow check recognises]`: the
  grammar is installed, but the file registers no tool the engine knows.

The scan reports it too, as `analysis` in the JSON report and
`properties.aakAnalysis` in the SARIF run: per language, `status`
(`data-flow` or `pattern-fallback`), `grammar`, `candidateFiles` (files
holding a call named like a tool registration, the cheap test that picks what
to parse) and `analysedFiles` (those the engine decided). The console prints a
NOTE when such files exist but the grammar is missing.

## Gating

These rules gate builds as they did before the engine: their ids are not new,
and the TypeScript arm of AAK-TAINT-004 is the only part new to a rule.
Languages that get data flow later under their own rule ids ship without
failing builds until their precision is measured.
