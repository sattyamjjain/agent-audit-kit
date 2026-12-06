# Custom rules

A custom rule is a check of your own, written in YAML and run by `aak scan`
beside AAK's rules: "our MCP servers launch only pinned `@acme` packages", "every
command hook sets a timeout", "no instruction file names the retired deploy
script". A rule matches fields of a document with selectors and operators. Nothing
in a rule runs code.

```bash
aak scan . --custom-rules .aak/rules/            # a file, a folder of rule files, or a glob
aak rule validate .aak/rules/                    # each rule's first problem, as path:line: message
aak rule test .aak/rules/ --strict               # run each file's rules over its annotated samples
aak rule show CUSTOM-ACME-NPX-UNPINNED-001 --custom-rules .aak/rules/
```

Or list the files in `.agent-audit-kit.yml`, and every `aak scan` runs them:

```yaml
custom-rules:
  - .aak/rules/*.yml
```

[`examples/custom-rules/`](https://github.com/sattyamjjain/agent-audit-kit/tree/main/examples/custom-rules)
holds five rules, one or more per target, each with its tests.

## A rule file

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/schema/custom-rules-v1.schema.json
schemaVersion: custom-rules-v1
rules:
  - id: CUSTOM-ACME-NPX-UNPINNED-001
    title: An @acme package launched through npx without a version
    severity: high
    target: mcp-server
    category: supply-chain
    remediation: Pin the package to a release, as in npx -y @acme/search@2.4.1.
    references: [https://wiki.example.com/security/pinning]
    owasp-mcp: [MCP04:2025]
    help-uri: https://wiki.example.com/security/aak/npx-unpinned
    match:
      all:
        - { path: command, equals: npx }
        - { path: "args[*]", regex: "^@acme/" }
        - not: { path: "args[*]", regex: "^@acme/[^@]+@[0-9]" }
    message: "server {name} launches an @acme package with no version: {args}"
```

| Key | Required | Value |
|---|---|---|
| `schemaVersion` | yes | `custom-rules-v1` |
| `id` | yes | `CUSTOM-` then 3 to 81 capitals, digits or hyphens. AAK's own ids start `AAK-`, so a custom rule can never stand for one of AAK's, a retired one or a reserved prefix, and AAK's registry refuses a `CUSTOM-` id. Two files defining one id is an error |
| `title` | yes | One line, at most 200 characters |
| `severity` | yes | `critical`, `high`, `medium`, `low` or `info` |
| `target` | yes | `mcp-server`, `hook`, `skill` or `instruction` ([documents](#documents)) |
| `category` | no | One of AAK's categories but `composition`; by default `mcp-config`, `hook-injection`, `agentic-skill` or `agent-config` by target |
| `description` | no | Defaults to the title |
| `remediation` | yes | How to fix a finding |
| `references` | no | Up to 20 links or notes, printed with the rule in SARIF and `aak rule show` |
| `owasp-mcp`, `owasp-agentic`, `owasp-ast` | no | OWASP ids AAK maps (`MCP04:2025` or `MCP04`, `ASI04`, `AST03`); only an `mcp-server` rule takes `owasp-mcp` |
| `gating` | no | `false`: the rule reports at its severity but never fails `--fail-on`, `--ci` or the GitHub Action; the gate lists its findings under "Reported, not gating". Default `true` |
| `help-uri` | no | An http(s) link to your own page for the rule: SARIF's `helpUri`, the JSON report's `helpUri`, the console's `Docs:` line. Without it a finding has no link |
| `match` | yes | A [condition](#conditions) |
| `message` | no | The finding's evidence, with `{selector}` placeholders; `{{` and `}}` are braces. Each value is cut to 200 characters. Without it the evidence names the server, hook, skill or file |

An unknown key anywhere in the file is an error, so a misspelt key cannot leave a
rule quietly different from what you wrote. `schema/custom-rules-v1.schema.json`
gives an editor completion and red underlines; `aak rule validate` checks more than
the schema can (each pattern, each path's field) and names the line of each problem.

## Documents

A rule judges one document at a time. The files are the ones AAK's own readers
read, from its table of agent clients, so a rule on `command` reads a server in
Zed's, OpenCode's or an MCP Registry `server.json` dialect as it reads one in
`.mcp.json`.

| Target | One document per | Fields |
|---|---|---|
| `mcp-server` | server entry in any MCP config, in every client dialect | `name`, `client`, `file`, `transport`, `command`, `args`, `env`, `url`, `headers`, `cwd`, `raw` (the entry as read) |
| `hook` | hook handler in a hook file of any client AAK reads hooks for | `client`, `file`, `event`, `matcher`, `type`, `command`, `timeout`, `raw` |
| `skill` | `SKILL.md` | `file`, `name`, `frontmatter`, `allowed_tools`, `body`, `bundle_files` |
| `instruction` | instruction, rule, command or subagent file in Markdown (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/*.mdc`, ...) | `file`, `client`, `kind`, `text` |

`transport` is the entry's `type`, else `stdio` with a `command` and `http` with a
`url`. A Cline hook script is one document whose `command` is its command lines.
`allowed_tools` splits the frontmatter's `allowed-tools` at commas and spaces.
`bundle_files` lists the files beside a `SKILL.md`, at most 200 and three folders
down. A field the file does not set is absent, which `exists: false` tests.

Under `--include-user-config` (and `aak scan --machine`) an `mcp-server` rule also
reads your own MCP configs. `hook`, `skill` and `instruction` rules read the
scanned project only.

## Conditions

A condition is a leaf or a combinator:

```yaml
match:
  all:                                     # every item holds
    - { path: type, equals: command }
    - any:                                 # at least one item holds
        - { path: timeout, exists: false }
        - not: { path: event, in: [SessionStart, Stop] }
```

A leaf names a value with `path` and tests it with one operator:

| Operator | Operand | Holds when the value |
|---|---|---|
| `equals`, `not-equals` | a string, number, `true`, `false` or `null` | equals it, or does not (a number and its digits as a string are equal) |
| `in` | a list of 1 to 1,000 scalars | equals one of them |
| `regex`, `not-regex` | a pattern of at most 512 characters | matches somewhere, or does not, on any line ([patterns](#patterns)) |
| `startswith`, `endswith` | a string | is a string starting or ending with it |
| `contains` | a string | is a string holding it, a list with an item equal to it, or a map with that key |
| `exists` | `true` or `false` | is present, or absent |

### Selectors

| Selector | Names |
|---|---|
| `command` | a field |
| `env.HOME`, `frontmatter["allowed-tools"]` | a key of a map; quote a key that is not a plain name |
| `args[0]`, `args[-1]` | an item of a list, counted from the end when negative |
| `args[*]` | every item of a list |
| `env.*` | every value of a map |
| `env.@keys` | every key of a map |

With a wildcard a leaf holds when any value passes; `quantifier: all` makes it
every value. A leaf whose selector names nothing is false for every operator but
`exists: false`, so `not-regex` on a missing field is false too; write
`not: { path: X, regex: ... }` for "absent or not matching". A selector reads at
most 10,000 values.

### Patterns

`regex` and `not-regex` take Python's syntax and run on AAK's own matcher, whose
time grows with the length of the text and never with the shape of the pattern: a
pattern such as `(a+)+$` takes as long as `a+`. A value with line breaks is matched
line by line, so `^` and `$` are the start and end of a line, and a line longer than
4,096 characters is matched on its first 4,096. `(?i)` and the other inline flags
work. What only a backtracking matcher can run is refused when the file is loaded:
backreferences, lookahead and lookbehind, atomic groups, possessive repeats and
conditionals. So are a pattern over 512 characters, groups nested more than 32
deep, and counted repeats that write out past 4,000 states (`a{5000}`).

### One finding per line

A `regex` leaf on an instruction's `text` or a skill's `body` may say
`report: each-match`: the rule then reports once per matching line, at that line,
instead of once per file. It goes on the rule's `match` itself or on an item of its
top-level `all`, and a rule has at most one.

```yaml
match: { path: text, regex: "legacy-deploy\\.sh", report: each-match }
```

## Where findings go

A custom finding is reported and gated like any other: the console, JSON (its
`origin` is `custom`), SARIF (its own `rules[]` entry, tagged `custom`, with
`aakOrigin` and `aakRuleSource` in its properties), `--format compact`, the PR
summary, the compliance reports and `--fail-on`. `--rules` and `--exclude-rules`
take `CUSTOM-` ids; without `--rules` every loaded custom rule runs.

A waiver in `.agent-audit-kit.yml`, the baseline and `aak-ignore` comments
suppress custom findings as they do AAK's, except that an `aak-ignore` comment
cannot silence a `skill` or `instruction` rule: those judge text an agent reads,
and that text could carry its own comment. Use a waiver.

Custom rules never move AAK's own numbers: the rule count, `rules.json`, the
coverage pages and the OWASP coverage report describe AAK's rules only.

## Where rule files may be

`custom-rules` entries in `.agent-audit-kit.yml` are read relative to that file:
a file, a folder (its `*.yml` and `*.yaml`), or a glob, at most 200 files an entry.
A repository's config can come with the repository you scan, so its entries must
resolve, symlinks followed, inside the scanned project; one that resolves outside is
not read, and the scan reports it. A config `--config` names outside the project
may point inside its own folder. `--custom-rules` paths are yours and are read
wherever they are.

A rule file is read as AAK reads a repository's YAML: at most 1 MB, nesting and
aliases bounded. A file that cannot be read, is not valid, repeats an id another
file defines, or would take the scan past its cap (500 of them) is not used, and the
scan reports it as `AAK-INTERNAL-SCANNER-FAIL` against that file, so the run is
INCOMPLETE (exit 1 unless `--allow-scanner-failure`) rather than quietly missing its
rules. A `custom-rules` file that does not exist is reported the same way.

## Limits

- A scan loads at most 500 of them, a rule holds at most 100 leaves, and `all`,
  `any` and `not` nest at most 16 deep.
- A rule reports at most 100 findings in one file and the custom rules at most
  10,000 a scan; when a cap stops one, a `custom-rule-cap` notice (level note)
  says so in every report.
- An instruction or skill file over 512,000 bytes is not read, and is reported as
  not read.
- Building matcher states costs steps: one rule may spend 5,000,000 on one file and
  all rules 100,000,000 on a scan. A crafted pattern on a crafted file that needs
  more stops there, and the file is reported as not evaluated, so one file cannot
  stall a scan.
- Custom rules run in `aak scan` only: not in `aak check-file`, the config-gate
  hooks, the editor's language server or `aak mcp serve`.
- A rule's own tests, the `X.test/` folder beside `X.yml`, are never read by the
  custom rules, so their samples do not report on themselves. AAK's own rules still
  read them; add the folder to `ignore-paths` if their findings are noise.

## Testing a rule

The tests of `X.yml` live in `X.test/` beside it: a small project tree, such as
`X.test/.mcp.json`, `X.test/AGENTS.md` or `X.test/skills/deploy/SKILL.md`. A
comment annotates the next line that is not itself an annotation:

```jsonc
{
  "mcpServers": {
    // ruleid: CUSTOM-ACME-NPX-UNPINNED-001
    "acme-search": {"command": "npx", "args": ["-y", "@acme/search"]},
    // ok: CUSTOM-ACME-NPX-UNPINNED-001
    "acme-pinned": {"command": "npx", "args": ["-y", "@acme/search@2.4.1"]}
  }
}
```

| Annotation | Means |
|---|---|
| `ruleid: ID[, ID]` | the rule must report on that line |
| `ok: ID` | the rule must not report there |
| `todoruleid: ID` | a known miss, listed and never a failure |
| `todook: ID` | a known false report, listed and never a failure |

Comments may be `#`, `//`, `/* */` or `<!-- -->`. A finding of a tested rule on a
line no annotation names is a failure too. `aak rule test` copies the tree to a
temporary folder, blanks each annotation line (so line numbers hold and a JSON
sample with `//` annotations parses), runs only that file's rules and compares
rule, file and line. `--strict` also fails a rule no `ruleid:` or no `ok:` tests,
or one with no `X.test/` folder. It exits 0 when every test passes, 1 when one
fails and 2 for an invalid rule file; `--format json` writes a `rule-test-v1`
document. A whole-document finding lands on a server's name line, a hook's
command line, a skill's `name:` line or line 1 of an instruction file; in a
`SKILL.md`, put the annotation inside the frontmatter, above `name:`.

The copy takes regular files only (a symlink is skipped), at most 2,000 of them
and 50 MB in all.
