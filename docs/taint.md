# Tool-handler data flow

AAK-TAINT-001 to -005 report a tool argument that reaches a dangerous sink:
a shell command, `eval`, a file path, a URL or a SQL query. In Python an AST
pass decides them (`scanners/taint_analysis.py`). In TypeScript and JavaScript
a tree-sitter engine does (`scanners/_taint/`), when its grammar is installed.
The same engine reads Java, Kotlin, C#, Go, Ruby and PHP tool handlers under
rule ids of their own ([Java and Kotlin](#java-and-kotlin), [C#](#c), [Go](#go),
[Ruby](#ruby), [PHP](#php)), and a pattern arm reads Swift ones
([Swift](#swift)); none of those rules fails a build until its precision is
measured. Rust's rmcp tool handlers report under AAK-TAINT-001, -003, -004 and
-005 ([Rust](#rust)).

## Installing it

```bash
pip install "agent-audit-kit[taint]"
```

The extra adds `tree-sitter` (0.25 or later on Python 3.10 and later, the
first release that loads the C#, Go, Rust and PHP grammars pip picks there;
0.23 or later on Python 3.9), `tree-sitter-typescript` (0.23
or later), `tree-sitter-java` (0.23 or later), `tree-sitter-kotlin` (1.0 or
later), `tree-sitter-c-sharp` (0.23.1 or later; exactly 0.23.1 on Python
3.9, the last release with a 3.9 wheel), `tree-sitter-go` (0.23 or later;
below 0.24 on Python 3.9), `tree-sitter-rust` (0.23 or later; below 0.23.3
on Python 3.9, whose py-tree-sitter cannot load the later builds),
`tree-sitter-ruby` (0.23.1 or later) and `tree-sitter-php` (0.23.11 or later;
pip takes 0.23.11 on Python 3.9, the last release with a 3.9 wheel), all
prebuilt wheels. There is no Swift grammar in it: no tree-sitter-swift release
loads in the py-tree-sitter Python 3.9 gets. The Docker image installs the
extra, and so does the GitHub Action, which runs that image; the TypeScript
grammar added 6.6 MB to the image, the Java, Kotlin and C# grammars 12.0 MB
more, the Go and Rust grammars 2.5 MB more, and the Ruby and PHP grammars
6.3 MB more.

Without it, the TypeScript and JavaScript arms fall back to sink patterns:
every `eval(`, `child_process.exec(` or interpolated `.query(` in a file that
looks like an MCP server is reported, whether or not a tool argument reaches
it. A `child_process` call that runs a command written out in full
(`spawnSync("docker", ["info"])`, `execSync("pnpm build", { cwd })`), or a
path built from the module's own location by `path`, `url` or `new URL`
(`spawnSync(process.execPath, [join(__dirname, "cli.js")])`), leaves a tool
argument no way in and is not reported, and an AAK-TAINT-001 pattern
finding is HIGH, not the rule's CRITICAL, because it cannot show that a tool
argument reaches the call. Each finding says which arm ran, and so does the
scan (below).

## Sources: what counts as a tool argument

A file is parsed only when it holds a registration the engine looks for. The
handler may be written inline, or named as a function or `this.<method>` the
same file defines (`.bind(this)` included).

| Framework | Registration | Source |
|---|---|---|
| MCP TypeScript SDK | `server.registerTool(name, config, handler)` | the handler's first parameter, when `config` declares an `inputSchema` |
| MCP TypeScript SDK | `server.tool(name, [description], schema, [annotations], handler)` | the handler's first parameter, when a schema sits before it |
| MCP TypeScript SDK, low level | `server.setRequestHandler(CallToolRequestSchema, handler)`, or SDK 2.x's `server.setRequestHandler("tools/call", handler)` | `request.params.arguments` only, not the tool name |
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
| AAK-TAINT-001 | `child_process` `exec` and `execSync` (the command); `spawn`, `spawnSync`, `execFile`, `execFileSync` (the command, or any argument when an option sets `shell`); execa and shelljs command calls; `Bun.spawn`'s first element; the script a shell named as the program is given in an array written in the call (`sh`, `bash`, `zsh`, `dash` or `ksh`: the first operand after `-c`; `cmd`: everything after `/c` or `/k`; PowerShell: everything after `-Command` or `-EncodedCommand`) |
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

## Java and Kotlin

`scanners/jvm_taint.py` reads `.java`, `.kt` and `.kts` files with the Java and
Kotlin grammars and reports under rule ids of its own.

| Framework | Handler | Source |
|---|---|---|
| Spring AI | a method annotated `@Tool` from `org.springframework.ai.tool.annotation` | its parameters |
| LangChain4j | a method annotated `@Tool` from `dev.langchain4j.agent.tool` | its parameters |
| Spring AI MCP annotations | a method annotated `@McpTool` | its parameters; `request.arguments()` of a `CallToolRequest` parameter |
| MCP Java SDK | `SyncToolSpecification` / `AsyncToolSpecification`: `.callHandler((exchange, request) -> ...)` | `request.arguments()` |
| MCP Java SDK, older | `new SyncToolSpecification(tool, (exchange, arguments) -> ...)` | `arguments` |
| MCP Kotlin SDK | `addTool(...) { request -> ... }` in a file importing `io.modelcontextprotocol.kotlin` | `request.arguments`, `request.params.arguments` |

Parameters a framework injects are not sources: `ToolContext`, the MCP
exchanges and request contexts, `McpMeta`, `McpTransportContext`, a
`@McpProgressToken` or `@ToolMemoryId` parameter. A `@Tool` imported from any
other package is not a handler.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-JVM-001 | CRITICAL | `Runtime.exec` and `ProcessBuilder` (also `.command(...)`): the program, or the script a shell gets after `-c` or `/c`, or a whole command line or list built in a variable; Commons Exec `CommandLine.parse` |
| AAK-TAINT-JVM-003 | HIGH | `java.nio.file.Files` reads, writes, deletes, copies, moves, creates, lists and walks; `FileInputStream`, `FileOutputStream`, `FileReader`, `FileWriter`, `RandomAccessFile`, `ZipFile`, `JarFile`; `File` and `Path` methods that read, write, rename or delete (Kotlin's `readText`, `writeText` and the rest), through `Paths.get`, `Path.of`, `File(...)` and `resolve` |
| AAK-TAINT-JVM-004 | HIGH | `URL.openConnection` and `openStream`, `HttpRequest.newBuilder(uri)`, a `.uri(...)` builder call (java.net.http, Spring WebClient), RestTemplate's `getForObject` and its siblings, a Ktor client's request calls |
| AAK-TAINT-JVM-005 | HIGH | SQL built by concatenation, a Kotlin template, `String.format`, `formatted` or a `StringBuilder`, reaching JDBC `execute*`, `addBatch`, `prepareStatement`, `prepareCall`, JdbcTemplate or JdbcClient, or JPA's `createQuery` and `createNativeQuery` |
| AAK-TAINT-JVM-006 | MEDIUM | `new ObjectInputStream`, XStream `fromXML`, Jackson `readValue` in a file that turns on default typing, `Class.forName`, `loadClass`, `new URLClassLoader`, `ScriptEngine.eval`, SpEL `parseExpression` |
| AAK-SPRING-AI-FILTER-EXPR-001 | CRITICAL | `SearchRequest.builder().filterExpression(...)`, `FilterExpressionTextParser.parse(...)`, and the key of a `FilterExpressionBuilder` comparison |

AAK-SPRING-AI-FILTER-EXPR-001 is the agent-specific one. On Spring AI 1.0.0 to
1.0.4 and 1.1.0 to 1.1.3, `SimpleVectorStore` evaluates a filter expression as
SpEL, so a tool that passes its caller's text as the filter lets the caller run
code (CVE-2026-22738); on fixed releases it still lets the caller rewrite the
filter. Build the filter from fixed keys and pass the argument only as a value
(`b.eq("tenant", tenant)`). Spring AI's version is not read: the version pin for
the advisory belongs in `jvm_mcp_sdk_pins.py`.

What clears a value: `Integer.parseInt` and the other number and boolean
parsers, Kotlin's `toInt()` and its siblings, `UUID.fromString`, and `Math.*`
clear it for every sink; `getFileName()`, `getName()` and Commons IO's
`FilenameUtils.getName` clear it for paths. A `startsWith` check in an `if`
condition on a path from `normalize()`, `toRealPath()` or a canonical path
(`Path target = root.resolve(name).normalize(); if (!target.startsWith(root))
throw ...`) clears it for the calls on that name to the end of the block. A
URL whose host is fixed before the argument only chooses the path.

## C\#

`scanners/csharp_taint.py` reads `.cs` files (not under `bin/` or `obj/`) with
the C# grammar.

| Framework | Handler | Source |
|---|---|---|
| MCP C# SDK | a method with `[McpServerTool]` | its parameters; `context.Params.Arguments` of a `RequestContext<...>` parameter |
| MCP C# SDK, low level | `WithCallToolHandler((request, cancellationToken) => ...)` | `request.Params.Arguments` |
| Semantic Kernel | a method with `[KernelFunction]` | its parameters; a `KernelArguments` parameter as a whole |

Parameters dependency injection fills in are not sources: `IMcpServer`,
`McpServer`, `Kernel`, `CancellationToken`, `HttpClient`, `ILogger`,
`ILoggerFactory`, `IServiceProvider`, `IProgress<...>`, `IConfiguration`, and
anything marked `[FromServices]` or `[FromKeyedServices]`. Any other parameter
is a source, a service of the project's own included.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-CSHARP-001 | CRITICAL | `Process.Start` and `ProcessStartInfo` (constructor, initializer, or a later `FileName` or `Arguments` assignment): the program, or the arguments a shell gets after `/c` or `-c`; CliWrap `Cli.Wrap` |
| AAK-TAINT-CSHARP-003 | HIGH | `File` and `Directory` reads, writes, appends, opens, creates, deletes, copies, moves and listings; `FileStream`, `StreamReader`, `StreamWriter`; `FileInfo` and `DirectoryInfo` methods, through `Path.Combine`, `Path.Join` and `Path.GetFullPath` |
| AAK-TAINT-CSHARP-004 | HIGH | `HttpClient` `GetAsync`, `GetStringAsync`, `PostAsync` and the rest, `new HttpRequestMessage`, `WebRequest.Create`, `WebClient` downloads and uploads |
| AAK-TAINT-CSHARP-005 | HIGH | SQL built by concatenation, an interpolated string, `string.Format`, `string.Concat` or a `StringBuilder`, reaching an ADO.NET command or its `CommandText`, or Dapper; the argument in any form reaching EF Core's `ExecuteSqlRaw`, `FromSqlRaw` or `SqlQueryRaw` |
| AAK-TAINT-CSHARP-006 | MEDIUM | `BinaryFormatter` and the other dangerous formatters' `Deserialize`, `JsonConvert.DeserializeObject` in a file that turns `TypeNameHandling` on, `Type.GetType`, `Assembly.Load*`, Roslyn `CSharpScript` calls |

What clears a value: `int.Parse` and the other parsers, `Convert.ToInt32` and
its siblings, and `Math.*` clear it for every sink; `Path.GetFileName` and
`Path.GetExtension` clear it for paths. A `StartsWith` check in an `if`
condition on a path from `Path.GetFullPath` clears it for the calls on that
name to the end of the block. EF Core's `FromSql`, `FromSqlInterpolated` and
`ExecuteSqlInterpolated` take an interpolated string as parameters and are not
sinks.

## Go

`scanners/go_taint.py` reads `.go` files with the Go grammar. A file is parsed
only when it calls `AddTool` and imports `github.com/mark3labs/mcp-go` or
`github.com/modelcontextprotocol/go-sdk`.

| SDK | Registration | Source |
|---|---|---|
| mcp-go | `s.AddTool(tool, handler)`, `handler(ctx, request mcp.CallToolRequest)` | what `request.GetArguments()`, `GetRawArguments()`, `RequireString(...)`, `GetString(...)` and their slice forms return; `request.Params.Arguments`; the destination of `request.BindArguments(&v)` |
| mcp-go, typed | `s.AddTool(tool, mcp.NewTypedToolHandler(h))` or `NewStructuredToolHandler(h)` | `h`'s third parameter, and the above |
| MCP Go SDK | `mcp.AddTool(server, tool, handler)`, `handler(ctx, req *mcp.CallToolRequest, in In)` | `in`, and `req.Params.Arguments` |
| MCP Go SDK, raw | `server.AddTool(tool, handler)`, `handler(ctx, req *mcp.CallToolRequest)` | `req.Params.Arguments`, and so the destination of `json.Unmarshal(req.Params.Arguments, &v)` |

The handler is a function literal, or a function or method the same file
declares (`handle`, `h.handle`). mcp-go's number and bool getters and the tool's
name are not sources.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-GO-001 | CRITICAL | `exec.Command` and `exec.CommandContext`: the program, or the script a shell gets after `-c` or `/c` |
| AAK-TAINT-GO-003 | HIGH | `os.ReadFile`, `WriteFile`, `Open`, `OpenFile`, `Create`, `Remove`, `RemoveAll`, `Mkdir`, `MkdirAll`, `Truncate`, `Rename`; `ioutil.ReadFile` and `WriteFile`; through `filepath.Join`, `Clean`, `Abs` and the like |
| AAK-TAINT-GO-004 | HIGH | `http.Get`, `Head`, `Post`, `PostForm`, `http.NewRequest` and `NewRequestWithContext`, and the same methods on an `http.Client` the file declares or on `http.DefaultClient` |
| AAK-TAINT-GO-005 | HIGH | a query built by `fmt.Sprintf`, `+`, `+=` or a `strings.Builder` reaching `database/sql`'s `Query`, `QueryRow`, `Exec`, `Prepare` or their `Context` forms |

What clears a value: a number parsed from it (`strconv.Atoi`), and for paths
`filepath.Base`. A path check in an `if` condition guards the name it checks,
and a path built in place from that name, to the end of the block:
`filepath.IsLocal(name)`, a checked `filepath.Rel` (`rel, err :=
filepath.Rel(root, full); if err != nil || strings.HasPrefix(rel, "..")`), a
`strings.HasPrefix` on a path from `filepath.Clean`, `Join`, `Abs` or
`EvalSymlinks`, or a call whose name says it checks containment. A call on an
`os.Root` (`os.OpenRoot(dir)`) is not a sink. Go has no pattern arm: without the
grammar no Go file is analysed, and the scan says so.

## Rust

`scanners/rust_pattern_scan.py` reads a `.rs` file only when it holds `#[tool`,
`tool_router`, `ServerHandler` or `rmcp::`, and asks the engine first.

| SDK | Handler | Source |
|---|---|---|
| rmcp | a method with `#[tool]` or `#[tool(...)]`, in a file importing `rmcp` | the names a `Parameters(...)` or `Parameters<T>` parameter binds; the older `#[tool(param)]` and `#[tool(aggr)]` parameters |
| rmcp, low level | `call_tool(&self, request, context)` in an `impl ServerHandler for ...` | `request.arguments` |

| Rule | Sinks |
|---|---|
| AAK-TAINT-001 | `Command::new` (std or tokio) given the argument as the program; the script a shell named as the program is given in a `.arg` or `.args`, on the builder chain or on a variable holding the command (its calls read in source order, starting over where it is assigned another command), read as the TypeScript arm reads an argument array, except that it reads through `env`, takes a non-literal before `-c` as an option, reads every non-literal after a non-literal script, and after a literal script the operands that follow unless it passes them only as quoted arguments of data commands (`git log "$1"`); `libc::system` and `libc::popen` |
| AAK-TAINT-003 | `std::fs` and `tokio::fs` reads, writes, creates, removes, copies, renames and permission changes, `File::open`, `File::create`, `OpenOptions`'s `open`, through `Path::new`, `PathBuf::from` and `join` |
| AAK-TAINT-004 | `reqwest::get`, and a reqwest `Client`'s `get`, `post`, `put`, `patch`, `delete`, `head` and `request` |
| AAK-TAINT-005 | SQL built by `format!`, `+` or `push_str` reaching `sqlx::query`, `query_as` or `query_scalar`, a rusqlite or tokio-postgres `execute`, `query`, `query_row`, `prepare` or `batch_execute`, or a `query!`, `query_as!` or `sql!` macro holding a `format!` |

What clears a value: `file_name()` for paths, a number parsed with a turbofish
(`x.parse::<u32>()`), and a `starts_with` check in an `if` condition on a path
from `canonicalize()`, directly or through a `match` on its result. No `unsafe`
block is a sink: it says nothing about where a tool's input goes. A file the
engine does not decide (no grammar, or no handler it recognises) gets the sink
patterns it had before: `Command::new` or `.arg` given a `format!` string, and a
`sql!`, `query!` or `query_as!` macro given one or a concatenation, on the
call's own line. An AAK-TAINT-001 pattern finding there is HIGH, as in
TypeScript.

## Java, Kotlin and C#: scope and fallback

Both arms follow a tool argument within its handler, lambdas written inside it
included, and into one method the same file defines (its first eight
parameters), and back out of it when that method returns a value built from
the parameter. They do not follow a value kept in a field, handed to a service
injected from another class (the usual shape of a Spring or ASP.NET service
layer), or passed two calls deep. A method called on a value that does not
carry the argument returns nothing they follow, so a lookup in an allowlist is
not followed. The caps are the TypeScript engine's (below).

Without the grammar, the pattern arm reads the same handlers with regular
expressions: a line in a handler's body that calls a sink and names a
parameter, or a local assigned from one on an earlier line, is reported, with
the tag `[pattern match: install agent-audit-kit[taint] for data-flow
analysis]`. It sees no guard and no sanitizer, so it reports some lines the
data-flow arm clears. With the grammar, a file whose handlers the engine does
not recognise is read by neither arm.

`ScanResult.analysis` has a row for `java`, `kotlin`, `csharp`, `go` and `rust`
as it has for `typescript`. Go and Rust follow a tool argument as far as the
other languages do (within the handler and into one function the same file
defines, called by name or, in Rust, as a `self` method); a Go method call
(`h.run(cmd)`) and a value kept in a struct field are not followed.

## Ruby

`scanners/ruby_php_swift_sinks.py` reads `.rb` files with the Ruby grammar (not
under `vendor/`).

| Framework | Handler | Source |
|---|---|---|
| MCP Ruby SDK | a class whose superclass is `MCP::Tool`: its `def self.call` (or `def call` in `class << self`) | its parameters |
| MCP Ruby SDK | `MCP::Tool.define(...) do \|args, server_context:\|`, `server.define_tool(...) do \|args, server_context:\|` | the block's parameters |
| fast-mcp | a class whose superclass is `FastMcp::Tool`, `ActionTool::Base` or `ApplicationTool`: its `def call` | its parameters |

`server_context:` (the SDK fills it in) and a `&block` parameter are not
sources. A tool class whose superclass is another class of the project's own
is not read.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-RUBY-001 | CRITICAL | `system`, `exec`, `spawn`, backticks and `%x()`, `Open3`, `IO.popen`, `PTY.spawn`: the whole command line, the program, or the script a shell gets after `-c` |
| AAK-TAINT-RUBY-002 | CRITICAL | `eval`, `instance_eval`, `class_eval`, `module_eval` on a string; `load`, `require`, `require_relative`; the method name `send`, `public_send` or `__send__` is given |
| AAK-TAINT-RUBY-003 | HIGH | `File` and `IO` reads, writes, opens, deletes, renames and links; `FileUtils`; `Dir` listings, creates and deletes; `Kernel#open`; `Pathname` methods (on a `Pathname.new`, `Pathname(...)` or `Rails.root` value), through `File.join`, `File.expand_path` and `Pathname#join` |
| AAK-TAINT-RUBY-004 | HIGH | `Net::HTTP` (`get`, `get_response`, `post`, `post_form`, `start`, `new`), `URI.open`, `URI(...).open` and `.read`, HTTParty, Faraday, RestClient, http.rb, Excon, Typhoeus |
| AAK-TAINT-RUBY-005 | HIGH | SQL built by interpolation (a heredoc included), `+`, `%` or `format`, reaching `execute`, `exec`, `exec_query`, `query`, `prepare`, `find_by_sql`, `select_all` and its siblings, or an Active Record string condition (`where`, `order`, `group`, `having`, `joins`, `pluck`, `from`, `update_all`, `delete_all`) |

What clears a value: `Integer()`, `Float()`, `to_i`, `to_f` and the predicates
(`empty?`, `include?`, `size`) clear it for every sink; `File.basename` clears
it for paths; `Shellwords.escape` and `shellescape` for commands; `quote`,
`sanitize_sql` and their siblings for SQL. A `start_with?` check in an `if` or
`unless` condition (a statement or a modifier) on a path from
`File.expand_path`, `File.realpath` or `Pathname#cleanpath` clears it for the
calls on that name to the end of the block. A URL whose host is fixed before the
argument, in an interpolated string, a `+`, `format` or `URI.join`, only
chooses the path.

## PHP

`scanners/ruby_php_swift_sinks.py` reads `.php` files with the PHP grammar (not
under `vendor/`).

| Framework | Handler | Source |
|---|---|---|
| MCP PHP SDK (and php-mcp/server) | a method with `#[McpTool]`, or the `__invoke` of a class with it | its parameters |
| MCP PHP SDK | `->addTool(function (...) {...})`, `->addTool(handler: fn (...) => ...)` | the closure's parameters |
| php-mcp/server | `->withTool(function (...) {...})` | the closure's parameters |
| Laravel MCP | `handle(Request $request)` of a class extending `Laravel\Mcp\Server\Tool` | the `Request` parameter alone |

Parameters typed `RequestContext`, `ClientGateway`, `SessionInterface` or
`MessageFactory` (the SDK injects them), or `int`, `float` or `bool` (they hold
no text), are not sources. A handler named as `[Tools::class, 'run']` is not
read.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-PHP-001 | CRITICAL | `exec`, `shell_exec`, `system`, `passthru`, `popen`, backticks and `Process::fromShellCommandline` (the command line); `proc_open`, `pcntl_exec` and `new Process` (the command line, the program, or the script a shell gets after `-c`) |
| AAK-TAINT-PHP-002 | CRITICAL | `eval`, `assert`, `create_function`; `include`, `require` and their `_once` forms; `call_user_func`, `call_user_func_array` and `$name(...)` given the function's name |
| AAK-TAINT-PHP-003 | HIGH | filesystem functions (`file_get_contents`, `file_put_contents`, `fopen`, `file`, `readfile`, `unlink`, `mkdir`, `copy`, `rename`, `scandir`, `glob` and the rest), `SplFileObject` and the directory iterators, Laravel's `File` facade, through concatenation and `realpath` |
| AAK-TAINT-PHP-004 | HIGH | `curl_init`, `curl_setopt` of `CURLOPT_URL`, `get_headers`, `fsockopen`; Guzzle and Symfony HttpClient `request('GET', $url)`; a Guzzle client's `get` and `post` on a variable or property declared or made as one; Laravel's `Http` facade; a Guzzle `base_uri` |
| AAK-TAINT-PHP-005 | HIGH | SQL built by interpolation, `.`, `.=`, `sprintf` or `implode`, reaching `mysqli_query`, `pg_query` and their kin, PDO and mysqli `query`, `exec`, `prepare`, Doctrine DBAL, `$wpdb`, Laravel's `DB` facade or a query builder's `*Raw` methods |

What clears a value: `intval`, `(int)` and the other numeric and boolean casts,
`filter_var` with an integer, float or boolean filter, and the predicates
(`is_numeric`, `in_array`, `preg_match`) clear it for every sink; `basename`
for paths; `escapeshellarg` for commands (`escapeshellcmd` does not, since it
leaves option injection open); `mysqli_real_escape_string`,
`pg_escape_string` and `PDO::quote` for SQL. A `str_starts_with` check in an
`if` condition on a path from `realpath` (or on `realpath(...)` written in
place) clears it for the calls on that name to the end of the block.

## Swift

Swift has no data-flow arm: no tree-sitter-swift release loads in the
py-tree-sitter Python 3.9 gets (the current ones are grammar ABI 15, which
py-tree-sitter 0.23 cannot read), so `scanners/ruby_php_swift_sinks.py` reads
`.swift` files (not under `.build/`, `Pods/`, `Carthage/` or `DerivedData/`)
with patterns alone, with or without the extra. Its findings end
`[pattern match: no data-flow analysis for Swift]`.

It reads the closure given to the MCP Swift SDK's
`server.withMethodHandler(CallTool.self) { params in ... }` (the `handler:`
form too). `params.arguments` is the source, and so is a name assigned from it
on an earlier line of the closure, through any number of assignments;
`params.name`, the tool's name, is not. A line that calls a sink and names one
is reported.

| Rule | Severity | Sinks |
|---|---|---|
| AAK-TAINT-SWIFT-001 | CRITICAL | a `Process`'s `executableURL` or `launchPath`, `Process.run`, `system`, `popen`, `posix_spawn`, the `exec` functions; `arguments` on a line holding `-c` |
| AAK-TAINT-SWIFT-002 | CRITICAL | `NSExpression(format:)`, JavaScriptCore `evaluateScript`, `dlopen` |
| AAK-TAINT-SWIFT-003 | HIGH | `FileManager` reads, writes, moves, copies, listings and removals, `String(contentsOfFile:)`, `Data(contentsOf:)`, `write(to:)` and `write(toFile:)`, `FileHandle` |
| AAK-TAINT-SWIFT-004 | HIGH | `URLSession` requests, `URLRequest(url:)`, Alamofire `AF.request`, AsyncHTTPClient `HTTPClientRequest(url:)` |
| AAK-TAINT-SWIFT-005 | HIGH | SQL built by interpolation, `+` or `String(format:)`, reaching `sqlite3_exec`, `sqlite3_prepare`, GRDB's `execute(sql:)` or `fetchAll(db, sql:)`, SQLite.swift's `run`, `prepare` or `scalar` |

It sees no guard and no sanitizer, does not follow a value into a function (the
usual `switch params.name` that calls one function per tool), and misses a
value built over several lines. A line whose URL literal fixes the scheme and
host before the argument is not reported as a request. PostgresNIO's `query`
and GRDB's `literal:` bind interpolated values and are not sinks.

## Ruby and PHP: scope and fallback

The data-flow arm follows a tool argument within its handler, blocks and
closures written inside it included, into one method or function the same file
defines (its first eight parameters), and back out of it when that method
returns a value built from the parameter (Ruby's implicit return of the last
expression included). It does not follow a value kept in an instance variable
or a property, or passed two calls deep, and a function it does not know
returns nothing it follows. A call to a method the file defines (`self.execute`,
`$this->exec()`) is followed into that method, never taken for the database or
shell call it is named like.

Without the grammar, the pattern arm reads the same handlers with regular
expressions: Ruby bodies by counting `def`, `do` and `end` keywords, PHP bodies
by matching braces. A line in a handler's body that calls a sink and names a
parameter, or a name assigned from one on an earlier line of the body, is
reported with the tag `[pattern match: install agent-audit-kit[taint] for
data-flow analysis]`. It sees no guard and no sanitizer, follows no helper, and
misses a value built over several lines (a heredoc), so it reports some lines
the data-flow arm clears and misses some it reports.

`ScanResult.analysis` has a row for `ruby` and `php`; Swift has none, since
installing the extra would not change how Swift is read.

## TypeScript and JavaScript: scope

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

The pattern arm takes a TypeScript file for an MCP server when it names the
class `McpServer` (spelled so, or `MCPServer`) or `@tool`, or names
`createServer`, or `McpServer` in another case, beside an import of the SDK's
server modules (1.x's `@modelcontextprotocol/sdk/server/...`, or 2.x's
`@modelcontextprotocol/server`, its HTTP middleware `@modelcontextprotocol/node`,
`/express`, `/hono` and `/fastify`, or `@modelcontextprotocol/server-legacy`), a
registered tool (`server.tool(`,
`server.registerTool(`) or a `CallToolRequestSchema` handler. `createServer`
alone is Node's `http.createServer` and `net.createServer` too, and `mcpServer`
alone any variable or property: on 16 vendors' MCP server repositories every
file either word let in alone was a test, a script, a CLI or a module that
registers no tool, none a server. A JavaScript file needs one of those three
markers.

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
- `[pattern match: no data-flow analysis for Swift]`: a Swift finding, which
  only the pattern arm makes.

The scan reports it too, as `analysis` in the JSON report and
`properties.aakAnalysis` in the SARIF run: per language, `status`
(`data-flow`, `pattern-fallback`, or `not-analysed` for Go, which has no
pattern arm), `grammar`, `candidateFiles` (files
holding a call named like a tool registration, the cheap test that picks what
to parse) and `analysedFiles` (those the engine decided). The console prints a
NOTE when such files exist but the grammar is missing.

## Gating

AAK-TAINT-001 to -005 gate builds as they did before the engine: their ids are
not new. An AAK-TAINT-001 pattern finding, in TypeScript, JavaScript or Rust,
reports HIGH, so it fails a build run with `--fail-on high` and not one at the
default `--fail-on critical`; a data-flow finding stays CRITICAL. The TypeScript arm of AAK-TAINT-004 and the Rust arms of AAK-TAINT-003
and -004 are the parts new to a rule; the Rust arm replaces the Rust patterns
on the same ids, as the TypeScript arm did.

AAK-TAINT-JVM-*, AAK-TAINT-CSHARP-*, AAK-TAINT-GO-*, AAK-TAINT-RUBY-*,
AAK-TAINT-PHP-* and AAK-TAINT-SWIFT-* report at their severity but do not fail
a build (`--fail-on`, `--ci`, the GitHub Action, `aak diff --fail-on-new`) until
[`benchmarks/taint_polyglot/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/taint_polyglot/RESULTS.md)
publishes 30 or more adjudicated findings for a rule with a Wilson lower bound
of at least 60% precision. AAK-SPRING-AI-FILTER-EXPR-001 gates from the start:
it reads one narrow shape that an advisory names.
