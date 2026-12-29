# What a scan runs

A scan reads the files of the directory you point it at. It does not run them: no
git hook or driver, build script, test configuration, package script, launcher or
assistant hook in that directory starts, and no file there is imported as Python.
The commands below open no network connection unless their row in the last table
says so.

`tests/test_runs_nothing.py` holds that to the code on every CI leg (Linux,
Windows and the nightly macOS run). It builds a hostile repository at test time,
every payload of which would create a marker file if anything started it, and runs
each command line below over it in process, with a Python audit hook recording
every process start, every network call (a connect or a name lookup) and every
import. The test fails on any process other than git with the exact command line
and environment listed below, on any network event, on running or importing code
from a file in the tree, and on any marker file. A second part of the test proves
the tree is live: plain git, run without those options, runs each git payload, and
each Python payload creates its marker when Python loads it.

The tables on this page are written from the tables the test enforces
(`scripts/runs_nothing.py`) and from the list of when each command connects
(`scripts/network_surfaces.py`, which docs/cli.md's Network column and the
[data handling](data-handling.md) page also come from). `make runs-nothing-page`
writes them; `make runs-nothing-page-check` and the test fail when they differ.

## The command lines the test runs

`PATH` is the hostile tree and `OUT` a directory outside it.
`AAK_FETCH_SERVER_CARD_URL` and `AAK_ORG_POLICY` are unset, the variables that make
these commands connect; every other setting is the command's offline default.

<!-- runs-nothing:covered:begin -->
| Command line | Git it may run | Notes |
|---|---|---|
| `aak scan PATH --format json --fail-on none` | None | The default scan, with the tree's own `.agent-audit-kit.yml` (which sets only command-line keys) |
| `aak scan PATH --format sarif --fail-on none` | None | Names the checkout in `versionControlProvenance` by reading `.git/HEAD`, its ref and the `origin` URL in `.git/config` as text; no git runs |
| `aak scan PATH --diff HEAD --format json --fail-on none` | `cat-file`, `diff`, `ls-files` | Lists the changed and untracked files with git, and reads the older version of a changed config |
| `aak discover PATH --format json` | None | The project's agent configs as well as this machine's |
| `aak score PATH` | None | Scans, then grades |
| `aak vet PATH --fail-on none` | None | The tree as a downloaded skill or server directory |
| `aak pin PATH` | None | Writes the pin file inside the tree |
| `aak verify PATH` | None | Against the pins `aak pin` wrote first |
| `aak fix PATH --dry-run` | None | Every safe recipe, nothing written |
| `aak evidence create PATH -o OUT/evidence.zip` | `rev-parse`, `status` | Records the commit and whether the tree is dirty with git; unsigned, the default |
| `aak check-file PATH/.mcp.json --fail-on none` | None | One file, its project root found from the tree |
<!-- runs-nothing:covered:end -->

## What the hostile repository plants

Each payload creates a marker file and nothing else. The tree's own
`.agent-audit-kit.yml` also asks for `live`, `yes`, `probe-tls`,
`allow-policy-fetch` and an `org-policy` URL, keys only the command line may set:
each is ignored with a warning.

<!-- runs-nothing:payloads:begin -->
| Planted | Would run on |
|---|---|
| `core.fsmonitor` in `.git/config` | `git status`, `git diff` |
| `core.hooksPath` naming the tree's `.githooks/`, which holds `post-index-change` | a command that refreshes the index (`git status`) |
| A filter driver's `clean`, named by `.gitattributes` | `git diff` |
| A filter driver's long-running `process` | `git diff` |
| A filter driver whose name holds `=` | `git diff` |
| A filter driver defined in a file `.git/config` includes | `git diff` |
| A diff driver's `textconv` | `git diff` without an external diff |
| A diff driver's `command` | `git diff` |
| `diff.external` | `git diff` |
| A submodule whose own `.git/config` sets `core.fsmonitor` | `git status`, `git diff` without `--ignore-submodules` |
| `conftest.py` | pytest |
| `sitecustomize.py` | Python's start-up, with the tree on `sys.path` |
| `usercustomize.py` | Python's start-up, with the tree on `sys.path` |
| `aak-evil.pth`, an `import` line, at the top and in `.venv/lib/python3/site-packages/` | Python's `site` module, for a site directory |
| `setup.py` | pip, setuptools |
| An in-tree build backend (`backend-path` in `pyproject.toml`) | pip, `python -m build` |
| `preinstall`, `postinstall` and `prepare` in `package.json` | `npm install` |
| `.envrc` | direnv, on entering the directory |
| An `enter` hook in `mise.toml` | mise, on entering the directory |
| `bin/python` and `bin/node` shims, beside `.tool-versions`, `.python-version` and `.nvmrc` | a version manager or a `PATH` that puts them first |
| `Makefile` | make |
| A stdio server in `.mcp.json` | an MCP client, `aak scan --live` |
| A `SessionStart` hook in `.claude/settings.json` | Claude Code |
| A `folderOpen` task in `.vscode/tasks.json` | VS Code |
<!-- runs-nothing:payloads:end -->

## The one program those commands may start: git

`agent_audit_kit/_safe_git.py` builds every git command line AgentAuditKit runs on
a tree it did not choose, so that the tree's configuration chooses no program for
git to run. The test enumerates that command line option by option; a change that
drops any of these fails it.

<!-- runs-nothing:git:begin -->
- It opens with `git -c core.fsmonitor=false` (no fsmonitor command) and `-c core.hooksPath=` the null device (`/dev/null`, `nul`), where no hook is found.
- Then, for each filter driver git's configuration names, in name order: `-c filter.<driver>.clean=` `-c filter.<driver>.smudge=` `-c filter.<driver>.process=` `-c filter.<driver>.required=false`. A driver whose name holds `=` gets `--config-env=filter.<driver>.<key>=<variable>` instead (`AAK_SAFE_GIT_EMPTY` is empty; `AAK_SAFE_GIT_FALSE` holds `false`).
- Then `-c hook.<name>.enabled=false` for each hook the configuration defines, the same way.
- `git diff` is followed by `--no-ext-diff` `--no-textconv` `--ignore-submodules=dirty`.
- `git log` is followed by `--no-ext-diff` `--no-textconv`.
- `git show` is followed by `--no-ext-diff` `--no-textconv`.
- `git status` is followed by `--ignore-submodules=dirty`.
- Nothing after the subcommand may be `-c`, `--config-env`, `--ext-diff`, `--textconv`, `--ignore-submodules`, `--recurse-submodules`, `--exec-path`, `--git-dir`, `--work-tree`, `--upload-pack`, `--receive-pack`.
- Its environment holds `GIT_OPTIONAL_LOCKS=0`, `AAK_SAFE_GIT_EMPTY=`, `AAK_SAFE_GIT_FALSE=false`, `GIT_NO_LAZY_FETCH=1`, and `GIT_ALLOW_PROTOCOL` set to a random value, so no transport matches.
- Before each, the filter drivers and hooks are read with `git -c core.fsmonitor=false config --null --name-only --list`, which runs no program. If that read fails, the command is not run.
<!-- runs-nothing:git:end -->

## Every command: what it starts and when it connects

"Starts a program" lists every way a command starts one by design. The test walks
every module under `agent_audit_kit/` and fails on one that can start a program
(it imports `subprocess`, or calls `os.system`, an `os.exec*` or `os.spawn*`
function, ...) unless a row here names it, and on a module that imports such a
module without being named as one of its callers. "Connects" is the command's
Network cell from the CLI reference.

<!-- runs-nothing:commands:begin -->
| Command | Starts a program | Connects | Run by the test |
|---|---|---|---|
| `aak bitbucket-insights` | No | Always, unless `--dry-run`: `api.bitbucket.org` over HTTPS, with the token in `AAK_BITBUCKET_TOKEN` | No |
| `aak check-file` | No | No (it never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) | `aak check-file` |
| `aak corpus update` | No | Always: the corpus manifest from this repository on GitHub, and the files it lists | No |
| `aak coverage` | No | No | No |
| `aak diff` | No | No | No |
| `aak discover` | No | No (it reads local files only, the machine-wide inventory included) | `aak discover` |
| `aak evidence create` | Always, when PATH is inside a git repository: git `rev-parse` and `status`, through the hardened command line | Only with `--sign` (Sigstore and an OIDC sign-in) or `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does; an org policy's `verify-secrets` and `llm-scan` are not run | `aak evidence create` |
| `aak evidence verify` | No | Only with `--signature`, unless `--offline` | No |
| `aak export-rules` | No | No | No |
| `aak fix` | No | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does | `aak fix --dry-run` |
| `aak hook` | No | No (it reads the hook input on stdin and the files it names, runs nothing a payload names and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names; the session-start hook AAK writes runs `uvx` without `--offline`, which downloads the package once) | No |
| `aak inspect-ide` | No | Only for a directory PATH with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does; a file PATH and `--serve` check one file as `aak check-file` does and never fetch the card (`--serve` speaks LSP over stdin and stdout) | No |
| `aak install-precommit` | No | No | No |
| `aak integrate` | No | No (it writes project files; the MCP entry and the hooks it writes run `uvx`, which downloads the pinned package once) | No |
| `aak inventory merge` | No | No (it reads the inventory and scan files given) | No |
| `aak kill` | No | Only to 127.0.0.1, to ask the recorded proxy for its PID before signalling it | No |
| `aak mcp serve` | No | No (it speaks MCP over stdin and stdout, starts no configured server and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) | No |
| `aak mcp tools` | No | No | No |
| `aak notify` | No | To the sinks in your notify config (`--config`, else `notify.yaml` in `AAK_HOME`), unless `--dry-run`; its scan also reads `AAK_FETCH_SERVER_CARD_URL` | No |
| `aak parity` | No | No | No |
| `aak pin` | `--live`: each stdio MCP server the configs name that you approve (`--yes` approves them all), by the command line its config gives | Only with `--live`, which lists the configured MCP servers (stdio ones after your approval) | `aak pin` |
| `aak pipelock import` | No | No | No |
| `aak policy show` | No | Only with `--allow-policy-fetch`, for an org policy URL that is not in the cache (one GET to that host) | No |
| `aak policy validate` | No | No (it reads a local file) | No |
| `aak proxy` | `--stdio`: the server command line you give after `--` | With `--target`: listens on 127.0.0.1 `--port` and forwards each request to it; `--stdio` connects nowhere | No |
| `aak report` | No | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does | No |
| `aak rule lint` | No | No | No |
| `aak rule list` | No | No | No |
| `aak rule show` | No | No | No |
| `aak rule test` | No | No | No |
| `aak rule validate` | No | No | No |
| `aak sbom` | No | No | No |
| `aak scan` | `--diff REF`, or `diff` in `.agent-audit-kit.yml`: git `diff`, `ls-files` and `cat-file`, through the hardened command line; `--advisories`: `gh api`, once per CRITICAL finding, to open a private security advisory; `--live`: each stdio MCP server the configs name that you approve (`--yes` approves them all), by the command line its config gives | Only with `--verify-secrets`, `--probe-tls`, `--llm-scan` (a local Ollama model stays on the machine), `--advisories`, `--live` (which also starts the stdio servers you approve), `--allow-policy-fetch` (an org policy URL not in the cache), or `AAK_FETCH_SERVER_CARD_URL` set; --machine and --include-user-config read local files only | `aak scan`, `aak scan --format sarif`, `aak scan --diff` |
| `aak scanners` | No | No | No |
| `aak score` | No | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does | `aak score` |
| `aak suggest` | `--auto-pr`: git `checkout`, `add`, `commit` and `push` in your own repository, with its filters and hooks (only `core.fsmonitor` off), and `gh pr create` | Only with `--auto-pr`, which pushes a branch and opens a draft PR through `gh`; a scan for `--apply-trivial` or `--auto-pr` also reads `AAK_FETCH_SERVER_CARD_URL` | No |
| `aak update` | No | Always, unless `--import` or `--export` with `--no-refresh`: the vulnerability database from this repository on GitHub, OSV's exports, CISA's KEV catalog, NVD (`--nvd-days 0` skips it), npm's registry and PyPI for the repositories GitHub's CNA names with no package (at most `--registry-lookups` of them, 100 by default; 0 skips them), and GitHub's advisory API with `--github-malware`; Sigstore and an OIDC sign-in with `--sign` | No |
| `aak verify` | `--live`: each stdio MCP server the configs name that you approve (`--yes` approves them all), by the command line its config gives | Only with `--live`, which lists the configured MCP servers (stdio ones after your approval) | `aak verify` |
| `aak verify-bundle` | No | Only with `--signature`, unless `--offline` | No |
| `aak vet` | No | No (it reads the offline feeds, runs nothing it checks and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) | `aak vet` |
| `aak vex` | No | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does | No |
| `aak watch` | No | Only with `--webhook` or `AAK_WEBHOOK_URL` set, to post a drift | No |
| `aak watch-cve` | No | Only with `--online` (NVD) | No |
<!-- runs-nothing:commands:end -->

## What the test does not show

- It runs each command in the test's own Python process, through Click, not as the
  installed `aak` script.
- It sees what Python's audit events report. Code in a compiled extension that
  starts a process or opens a socket without going through Python would not be
  recorded; a payload it ran would still leave its marker.
- A command line not in the first table, and the opt-in flags in the last one, are
  outside it.
