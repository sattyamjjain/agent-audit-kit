# FAQ

## Does it send my code anywhere?

No. A default scan reads files and makes no network connection. Each network use is
something you ask for: `--llm-scan`, `--verify-secrets`, `--probe-tls`, `--live`,
`aak update` and a few more, each listed with its endpoint and what it sends on
[Data handling](trust/data-handling.md). The one default that downloads is the GitHub
Action's `update-feeds` input, which fetches the public advisory feeds before a scan.

## Why did it exit 1?

Usually because the scan found an open CRITICAL finding: from 0.7.0 that fails the run
by default. It also exits 1 when the scan was incomplete (a scanner crashed, or refused
a file it could not parse safely), whatever `--fail-on` says. The last lines of the
console report say which. [Exit codes](reference/exit-codes.md) has the order the scan
checks them in.

## I upgraded and my pipeline fails now. How do I get the old behaviour?

Before 0.7.0 a scan exited 0 unless you set a threshold. Pass `--fail-on none`, or set
`fail-on: none` in `.agent-audit-kit.yml`, to report without failing. Better: record
today's findings in a [baseline](how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository)
and fail only on new ones.

## Why does the GitHub Action fail on HIGH when the CLI fails on CRITICAL?

The Action's `fail-on` input defaults to `high`; the CLI's `--fail-on` defaults to
`critical`. Set either to what you want.

## Why does it say the feed is stale?

The malicious-release and advisory feeds are offline copies, and past three days old
the scan says so. A NOTE about the copy bundled with the release is expected; a
WARNING means a cached copy has fallen behind or a feed could not be read.
`aak update` refreshes both. [The stale-feed warning](how-to/stale-feed.md) has the
details.

## Why are there no findings in this folder?

Check the report for a `NOTICE:` line. It means the scan read no MCP config, hook,
skill, plugin manifest or instruction file there, so an empty report is not an
all-clear. Point the scan at the project that holds them. Your own configs in your
home directory are read only with `aak scan . --include-user-config` or
`aak scan --machine`. A scan also skips `node_modules`, `.venv`, `build` and the other
[directories in this list](cli.md#directories-a-scan-skips).

## What does "advisory findings hidden" mean? What is AAK-MCP-ATTEST-001?

A few posture checks fire on nearly every MCP config, so they say more about the
ecosystem than about your project. They sit in an advisory tier: the scan counts them,
leaves them out of the report, the score and `--fail-on`, and says how many it hid.
AAK-MCP-ATTEST-001 (a server admitted without attestation) is one. `--include-advisory`
shows them. [Advisory findings](cli.md#advisory-findings) has the rule for joining the
tier.

## What does "Reported, not gating" mean?

Some rules report at their severity but fail no build until their precision is
published: the rules that read instruction files, the data-flow rules for languages
new to data flow, and one settings-helper rule. [Precision](explanation/precision.md)
lists the measurement each waits on.

## How do I silence one finding?

Three ways, none of which turns the rule off for everything else: an `aak-ignore`
comment on the line, a waiver in `.agent-audit-kit.yml` with an owner, a reason and an
expiry, or a baseline of findings you accept. [Suppress findings and adopt a
baseline](how-to/suppress-and-baseline.md) shows each. `--exclude-rules` turns a rule
off for the whole scan.

## I think a finding is wrong.

Run `aak rule show <ID>` first. Its Limitations section says which fields the rule
reads and what it counts as safe, which often explains the hit. If the rule is still
wrong, ask in [Discussions](https://github.com/sattyamjjain/agent-audit-kit/discussions/categories/q-a)
with the config line ([Support](trust/support.md) says what to include).

## Does it run my MCP servers?

Not by default: a scan reads files only. `--live` starts each stdio server after you
approve it, lists its tools, prompts and resources, and never calls a tool.
[Live enumeration](live.md) says what is sent.

## Does it use an LLM?

No, the rules are deterministic. `--llm-scan` is an opt-in second opinion on tool
descriptions, with a model you choose, local (Ollama) or hosted. [LLM scan](llm-scan.md)
says what is sent.

## Python package or binary?

Either. With Python 3.9 or later, `uvx agent-audit-kit scan .` runs it once and
`pipx install agent-audit-kit` installs `aak`. The standalone binaries for Linux,
macOS and Windows need no Python, and the Docker image runs in any CI. The binaries and
the image include the `taint` extra; with pip, install `agent-audit-kit[taint]` to get
data flow in languages other than Python. [Install](install.md) covers each.

## Does it work on Windows?

Yes. CI runs the test suite on Windows and macOS as well as Linux. Findings name files
with forward slashes on every OS, so a baseline or an `--ignore-paths` list works
across them. On a Windows console, a character the code page cannot show prints as
`?` in a piped report; write the report with `-o` to keep it whole.

## Which assistants and files does it read?

[Agent clients and the files AAK reads](coverage/clients.md) lists every path for each
client, and the ones it does not read yet. `aak discover --list-surfaces` prints the
same table for your OS.

## How is it different from mcp-scan?

[Migrate from mcp-scan](how-to/migrate-from-mcp-scan.md) maps the commands, and
[Comparisons](comparisons.md) covers the other tools.
