---
owners: [sattyamjjain]
last_verified: 2026-12-12
---
# Runtime and live checks

A default AAK scan reads files and talks to nothing. A few features reach past that: `aak scan --live`
starts or connects to the configured MCP servers and lists what they offer; `aak proxy` sits between a
client and one server; `--llm-scan` asks a model about tool text; `--probe-tls` asks a server which key
exchange it picks; `--sessions` reads exported agent transcripts; `aak vet` judges a package before
install. Every one is opt-in, and the rulings on this page exist to keep the offline promise intact.

Related pages: [scan and outputs](scan-and-outputs.md) (where these findings join the scan pipeline),
[integrations](integrations.md) (`aak mcp serve`), [advisory feeds](advisory-feeds.md).

## The offline promise and its edges

- `scripts/network_surfaces.py` is the one table of when each command, flag and variable goes online.
  It renders into `docs/cli.md`'s Network column and `docs/trust/data-handling.md`, and
  `tests/test_trust_pages.py` fails on a module that imports a network library no row names. A new
  network use adds its row in the same PR.
- Network and output-location settings come from the command line or the environment, never from the
  scanned repo's `.agent-audit-kit.yml` ([why](../decisions/2026-12-06-scanned-repo-cannot-choose-output-or-network.md)).
  A repo under scan must not make CI connect to hosts it chose, or write where it chose. `--probe-tls`,
  the `--live` options and `output` follow this.
- `verify-secrets` and `llm-scan` follow it too, with one more way in: the `defaults` of an org policy
  the operator names ([why](../decisions/2026-12-28-scanned-repo-cannot-turn-on-verify-secrets-or-llm-scan.md)).
- The 6 Dec completeness research put runtime gateways, hosted dashboards and red teaming in an
  out-of-scope register: a static read cannot judge them, and they break the offline, no-SaaS stance.
  `--live` is the one bounded exception, because 6 of 11 head-on open-source scanners enumerate live
  servers.

## `aak scan --live`

Sattyam's ruling of 6 Dec 2026: opt-in, ask before starting each server, list only
([why](../decisions/2026-12-06-live-opt-in-with-consent.md)).

Consent:
- On a terminal, one question per stdio server, default No. The question shows the config file and
  line, the command line with credentials masked, the names (never values) of the environment
  variables it gets, whether its launcher downloads code, and the feed the launch was checked against.
- Without a terminal and without `--yes`, nothing starts and each server is reported skipped
  (AAK-LIVE-001).
- `--yes` answers yes for every server, for CI. It works only together with `--live`; given alone, it
  and the other `--live-*` options are a usage error. Each server's command line is printed before it
  starts. `--live --yes` runs anywhere; there is no container check.

What it may send: every outgoing message passes `ALLOWED_METHODS` in `live/guard.py`: the discovery
probe, the handshake and the three list calls. `tools/call`, `resources/read` and `prompts/get` raise
before a byte is written.

What it refuses, even with `--yes`:
- a launch the malicious-release feed lists; a shell wrapper or shell metacharacters (the AAK-MCP-002
  test); `sudo`, `doas`, `pkexec` or `runas`; a server marked disabled;
- a publisher's manifest (Registry `server.json`, MCPB): never started;
- over HTTP: cloud metadata, link-local, multicast, unspecified and reserved addresses always; private
  ranges only with `--live-allow-private`; TLS below 1.2
  ([why](../decisions/2026-12-07-live-refuses-tls-below-1-2.md)). Literal headers in the config are not
  sent, so no credential of the user's leaves.

Behaviour to keep:
- `--include-user-config` does not widen `--live`.
- Live findings join after the `--diff` filter. `scan --live` compares live tool pins; `verify --live`
  exits 2 when a pinned server was not listed.
- A server that could not be listed is AAK-LIVE-002, one of `INCOMPLETE_RULE_IDS`, so the scan exits
  1 as incomplete rather than reading clean.
- AAK-MCP-001 is raised from INFO to CRITICAL for each declaration (config file, server name, URL)
  of a server `--live` listed over Streamable HTTP with no config header sent, no `${NAME}` in the URL
  and nothing evidence redaction masks in it. A 401 or 403, a failure or a skip leaves it INFO. The
  raise runs after the live findings are filtered, then the composition stand-down runs again, so a
  raised server stands its chains down as a static CRITICAL did. A user config's server is never
  contacted, so it stays INFO.
- The server's `instructions` are recorded (an optional key in `live-v1` output, #81).
- Limitation: a daemon that calls `setsid` leaves the process group and is not stopped. The Windows
  stop paths (`taskkill`, `tasklist`) first ran on the 0.7.0 release's Windows CI leg.

## `aak proxy` and `aak kill`

Sattyam's ruling of 6 Dec 2026: fix the proxy properly rather than label it experimental or retire it
([why](../decisions/2026-12-06-proxy-fixed-as-log-and-inspect.md)). The old proxy, judged from its
code, read one 64 KB chunk, posted raw bytes upstream, wrote no status line back and swallowed every
error.

What it is now: a log-and-inspect proxy for one server. It forwards everything unchanged and never
blocks or rewrites. Inspection runs the tool-poisoning checks on `tools/list` results. There is no
enforcement, by design; adding any would be a new product decision.
- HTTP (`--target URL`): listens on 127.0.0.1 only. Refuses a request whose Host is not the listener
  or whose Origin is not a loopback page (DNS rebinding). SSE passes through as it arrives; a mutation
  test fails if it buffers.
- stdio (`--stdio -- CMD`): bytes relayed unchanged both ways, each chunk logged just before it is
  relayed, no process left behind. The log records only the program's file name and argument count.
  It writes no pid file and opens no port, so `aak kill` does not apply
  ([why](../decisions/2026-12-07-stdio-proxy-has-no-pid-file.md)).
- `--log-bodies` is off by default: the log would then hold every secret that passes through.
- `aak kill` signals the recorded PID only after the proxy on the recorded port confirms it is that
  PID. The old pid file held a bare number, and `kill` signalled whatever process had it by then.

The experimental label stayed until a second client, the TypeScript MCP SDK, passed a real-client
test. It passed, and #1382 dropped the label on 9 Dec 2026
([why](../decisions/2026-12-06-proxy-experimental-until-second-client.md)). That client's lockfile
under `tests/fixtures` is installed in CI, so it stays scanned by osv-scanner rather than excluded. The
Python real-client tests need `mcp>=2.3,<3`, which `[dev]` installs on Python 3.10 and newer only.

Flaky proxy tests have failed unrelated PRs twice (a concurrency race fixed in #1372; `aak kill`
taking over 30 s on Python 3.13). Re-run once first; fix it in its own PR only if it fails again.

## One wire layer

`mcp_wire/` is one standard-library package for JSON-RPC, SSE, framing, Streamable HTTP and process
handling. The proxy, `--live` and `aak mcp serve` all use it
([why](../decisions/2026-12-06-one-shared-mcp-wire-layer.md)). `live/` keeps its send guard, consent
and DNS pinning; `proxy/` keeps its HTTP proxy, event log and inspection. The proxy and `--live` share
`tool_poisoning.check_server_tools`, extracted with proof that MCPTox's per-item results did not move;
a change there moves MCPTox.

## `--llm-scan`

- The default model is `ollama/gemma2:2b`, a local daemon: nothing leaves the machine. A `claude-*`,
  `gpt-*` or `gemini-*` model sends the tool text to that provider, with its API key variable.
- It reads tool metadata from MCP configs, `*tools*.json`, Python and TypeScript tool registrations
  and `SKILL.md`.
- A tool the model did not analyze (a refusal, an error) is AAK-LLM-002, never clean, and makes the
  scan incomplete.
- The canary (`llm-scan-canary.yml`, Mondays 05:17 UTC) runs the real code path with Haiku 5.5 and
  Sonnet 5.5 over ten synthetic tools. It uses a dedicated API workspace capped at $2 a month, key in
  the `LLM_CANARY_ANTHROPIC_API_KEY` secret ([why](../decisions/2026-12-10-llm-canary-with-capped-workspace.md)).
- First canary run, 10 Dec 2026: Haiku judged all ten correctly; Sonnet refused the most blatant
  poisoned sample, so the canary failed as designed. Users were not affected, since the default model
  is local. A docs note waits until a second run repeats the refusal; one run is not enough to
  publish.
- Sattyam's rule of 11 Oct 2026: spend API credits only on work his Claude Code subscription cannot
  do. Hosted `--llm-scan` checks and per-model evaluations are that work; nothing else is.

## `--probe-tls` and the PQC rules

Sattyam asked on 5 Dec 2026 for post-quantum research, then "do all of them" for every phase
([why](../decisions/2026-12-05-pqc-rules-low-info-and-opt-in-probe.md)). The result: nine AAK-PQC
rules at LOW or INFO, the opt-in probe, and a CycloneDX 1.7 CBOM, with no new category, framework or
OWASP id. `docs/post-quantum.md` says what each rule reads and what AAK cannot see.
- `--probe-tls` sends one TLS 1.3 ClientHello to each https MCP server and Agent Card URL the project
  names: up to 10 endpoints, 5 s each. Only the host name goes out, and the handshake is never
  completed. A classical choice is AAK-PQC-PROBE-001 (INFO). It is command-line only.
- The probe was checked against local OpenSSL 3.5.10 and 4.1.1 servers: hybrid and classical choices
  read right, a TLS 1.2-only server counts as not probed, and a deliberately invalid ML-KEM share is
  refused. On 5 Dec a real run saw api.anthropic.com pick the hybrid and mcp.stripe.com plain X25519.
- `pq_tls_defaults.json` has no user-updatable copy: the first releases with post-quantum defaults
  are fixed history, not a feed.
- Urgency: only P-256 CA keys and long-lived signing keys are treated as urgent; other curve use is
  precautionary, because no algorithm break was confirmed. Revisit if one is.
- Expires: RUNTIME-001's Java 21 row must change when Java 21.0.14 ships (due 2027-01-19).

## `--sessions`

It reads exported agent transcripts from a path the user passes: OpenAI Agents SDK traces, LangGraph
checkpoints, raw JSONL of tool calls, and AAK's own `*.session.json`. `sessions/` normalises them into
the shape AAK-AGENT-COMPOSE-002 reads, so the rule fires on real data without changing. It is local
and offline.

## `aak vet`

`aak vet` (and the MCP server's `aak_vet_install`) judges a package, launch command or downloaded
directory before install ([why](../decisions/2026-12-07-vet-runs-nothing.md)). It writes the request
as ordinary manifest files in a private temporary directory and runs the same scanners a project scan
runs. It never runs the command, never reads the network, never imports `agent_audit_kit.live`, and
applies no suppressions: a directory under review must not waive its own findings. A CRITICAL or HIGH
finding blocks, MEDIUM warns, anything else is ok. Ok means "no entry in the offline feeds", never
proof of safety, and a scanner that did not finish turns ok into warn.

## If you are changing this

- A new network path needs a row in `scripts/network_surfaces.py`, a command-line flag, and no config
  key, all in the same PR.
- Never add a method to `ALLOWED_METHODS` that calls a tool, reads a resource or gets a prompt. Never
  send a user's credential to a server `--live` lists.
- Process-starting and write paths are attack surface: keep the method allowlist, the address-class
  refusals, the consent prompt and the shell and privilege refusals.
- The proxy and `aak vet` never block, rewrite or run anything beyond what is stated above. Changing
  that, or making a network feature repo-settable, needs Sattyam's say-so.
- A change to the shared poisoning check, or to what the proxy inspects, moves MCPTox. Re-measure.
