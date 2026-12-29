# Threat model

This page is about AgentAuditKit itself: what an attacker could do to the
machine that runs it, to the verdict it gives, or to the data it handles, and
what the code does about each. It also covers [the environment AAK is built
in](#the-development-and-ci-environment), AI coding agents included. It is not about the agent pipelines AAK scans;
the [rules](../rules/index.md) cover those.

AAK is usually pointed at code someone else wrote: a pull request, a
dependency, a repository under review. So the main adversary is the author of
the scanned files. The others are whoever controls a feed AAK downloads, a
local process near `aak proxy`, and anyone who could tamper with AAK's own
release.

## Assets

- The machine running the scan, its files and its credentials (environment
  variables, git and `gh` logins, a CI job's `GITHUB_TOKEN`).
- The verdict: the findings and the exit code a CI gate acts on.
- Secrets inside the scanned repository, which findings quote.
- The offline feeds the verdict depends on.
- AAK's own release: the PyPI package, the container image, the signed rule
  bundle.

## Threats and mitigations

| Asset | Threat | Mitigation in code | Residual risk |
|---|---|---|---|
| The machine | A hostile file exhausts memory or CPU: a huge file, deep nesting, a YAML alias bomb, a line built to make a regular expression slow | Capped readers and refusing parsers in `agent_audit_kit/scanners/_helpers.py`. A refused file becomes an `AAK-INTERNAL-SCANNER-FAIL` finding and the run exits 1 as INCOMPLETE. `tests/test_stalls_line_lookups.py` and `tests/test_bounded_reads.py` time and size the readers on crafted inputs, and the readers are [fuzzed](#fuzzing) | A reader added without a stall test, or a read that goes around the capped readers. Caps bound each file, not the number of files, so a repository with a very large number of files still takes long to scan |
| The machine | A scanned file runs code during the scan | Scanners parse (Python's `ast`, `yaml.safe_load`, JSON, TOML, regular expressions) and never import, run or install project code. Python source past a nesting bound is refused before `ast.parse`, which runs where a parser crash cannot take the process down (`parse_python` in `agent_audit_kit/scanners/_helpers.py`) | `--diff`, `aak suggest --auto-pr` and `aak evidence create` run `git` in the scanned directory, and its `.git/config` can name programs for git to run. Their reads (`git status`, `git diff`, `git ls-files`) now turn off every one git starts on a read: `core.fsmonitor`, the repository's hooks (`git diff` rewrites the index, which runs `post-index-change`) and, since 0.7.17, the hooks its configuration defines, every filter driver git's configuration names (emptied, with `required` off, whatever its name), external diff and textconv drivers, `git status` inside submodules, and, since 0.7.17, the fetch a partial clone makes for an object it lacks (`agent_audit_kit/_safe_git.py`; `tests/test_diff_git_safety.py` plants each in a real repository, and AAK-GIT-CONFIG-EXEC-001 reports a planted fsmonitor, filter or diff driver, but not a hook the configuration defines, a filter with an empty name or a partial clone). A configuration git cannot read stops the read. Not stopped: `--auto-pr` then checks out a branch, adds, commits and pushes, and those keep the repository's filters (so git-crypt and LFS still work), hooks (`post-checkout`, `pre-commit`, `commit-msg`, `pre-push`), `core.sshCommand` and credential helper; it does not set `core.hooksPath`, so use it only in a repository whose `.git` you set up. A `--diff` that needs an object a partial clone has not fetched reports every finding, not only the changed files'. A git older than 2.31 fails a read whose filter driver's name holds `=` |
| The verdict | The scanned repository's own `.agent-audit-kit.yml` narrows the scan (`rules`, `exclude-rules`, `ignore-paths`, `severity`), sets `fail-on: none`, adds waivers or names a baseline that accepts its findings | `--config FILE` reads your file instead of the repository's. `--no-suppressions` ignores `aak-ignore` comments, waivers and the baseline. A waiver needs a reason, an owner and an `expires` date, and its finding reopens after that date. This repository puts its own `.agent-audit-kit.yml` and `.aak-baseline.json` under code-owner review (`.github/CODEOWNERS`) | A pull request that edits the config changes that run's verdict unless the CI job passes `--no-suppressions` (the GitHub Action's `no-suppressions: true`) and an org policy from a file the pull request cannot change (`org-policy` with `require-policy-sha256`), or a code owner reviews the file. `--no-suppressions` alone leaves the config's narrowing keys and `fail-on` to the repository. `--config` names a file in the checkout, which the same pull request can edit. `--diff REF` warns when the change loosens a config the scan used (`agent_audit_kit/commands/_config_change.py`), and gates nothing |
| The verdict | Text an agent reads (a tool description, a skill, an instruction file) carries its own `aak-ignore` comment | The rules that judge such text, and the malicious-feed rules, accept only a waiver or the baseline, never an inline comment (`CONTENT_RULE_IDS` in `agent_audit_kit/suppression/policy.py`). `tests/test_suppression_policy.py` fails when a rule in those scanner modules is missing from the set | A content rule added to a scanner module the policy does not list |
| The verdict | A scan that did not read everything passes as clean | A crashed scanner, a refused file, a tool `--llm-scan` did not analyze and a server `--live` could not list are findings that no filter, severity floor or suppression drops (`INCOMPLETE_RULE_IDS` in `agent_audit_kit/models.py`), and the run exits 1. An agent client's own file (an MCP config, a hook or settings file, a client's approval settings, an instruction file) that is over its reader's cap or does not parse as its client parses it is a refused file too | `--allow-scanner-failure` turns that exit off. Other files, such as source and manifests, are still skipped without a finding when they are over a scanner's own size cap or do not parse |
| The verdict | A stale or altered feed hides a malicious release or a vulnerable version | `aak update` downloads over HTTPS from fixed hosts (`agent_audit_kit/vuln_db.py`, `agent_audit_kit/malicious_feed.py`, `agent_audit_kit/nvd_feed.py`). Every console, JSON and SARIF report says which copy of each feed was read and how old it is, and `--fail-on-stale-feed` exits 2 on a stale one. The release workflow refuses to publish when the bundled feeds are more than 2 days older than the tagged commit | The downloads carry no signature of their own: whoever can change OSV's export, NVD's answer or this repository's `main` branch changes the feed. A copy under `~/.agent-audit-kit/` is as trustworthy as that directory's permissions |
| Data on the machine | Data leaves through a network use | Every network use is in [Data handling](data-handling.md), and each is off by default except the GitHub Action's `update-feeds`. `--verify-secrets`, `--llm-scan` and `--probe-tls` have no config key, so a repository cannot have its keys or text sent, or point the probe at hosts. `aak notify` reads its sinks (Slack, PagerDuty, Linear, Jira, Teams, a signed webhook), the environment variables their credentials and webhook URLs come from, and the Jira site and webhook URL they post to, only from the file `--config` names or `~/.agent-audit-kit/notify.yaml`; a `.aak-notify.yaml` in the scanned directory is never read, and alone it makes `aak notify` exit 2 before scanning (`resolve_notify_config` in `agent_audit_kit/integrations/notify.py`; `tests/test_integrations_notify.py` refuses a repository file naming every sink kind). Up to 0.6.39 `aak notify` read that file by default, so a scanned repository could name any of the operator's environment variables as the credential sent to PagerDuty or Linear. A sink's error names the variable or the server's answer with its credentials masked, never a value. The Jira sink refuses a site that is not https, since its token goes in every request; the webhook sink signs each request with HMAC-SHA256 over a timestamp and the exact body, so a receiver can refuse a forged or replayed one (`agent_audit_kit/integrations/sinks/`, `tests/test_notify_sinks.py`). `tests/test_trust_pages.py` fails on a module that connects without a row | An org policy the operator names (`--org-policy`, `AAK_ORG_POLICY`) can turn on `--verify-secrets` and `--llm-scan` for every scan it covers; a repository's config, and a policy its `extends` names, cannot (up to 0.7.17 a config could). `aak notify --config` naming a file inside the checkout (a CI job that keeps its notify config in the repository) reads whatever a pull request puts there: keep that file outside the checkout or under code-owner review. Evidence quotes the scanned files, so an alert carries text the repository's author wrote: Slack and Teams render Markdown in it, so a link written there can show as a link in the alert (Jira gets it in a code block, the webhook as JSON) |
| Secrets in the scanned repository | A secret is copied into a report, an alert, a pull-request comment or a webhook | `Finding` masks credential values in its evidence and related-location messages whenever they are set (`agent_audit_kit/models.py`, `agent_audit_kit/redaction.py`), so every output gets the masked text. The secret rules quote only a prefix of the key | A credential in a shape the redactor does not know. Placeholders (`${VAR}`), host names, paths and hashes are left as they are on purpose |
| Files on the machine | A fix or a default output lands outside the project, or follows a link | `_write_inside_project` and `_replace_inside_project` in `agent_audit_kit/fix.py` refuse a symlink, a FIFO and a target outside the project; `aak fix`, `aak pin`, `aak install-precommit`, `aak integrate`, `aak pipelock import` and `aak report`'s default output write through them. Since 0.7.17 so does a path given with `-o` or `--output`, `--ci`'s report among them, when it is inside the current directory or the scanned project (`agent_audit_kit/_output_file.py`, `tests/test_output_file.py`) | A path given anywhere else is written as given: it is the operator's choice |
| The machine | `--live` starts a server the scanned repository chose, or sends it something of yours | Off unless `--live` is on the command line; no config key turns it on. A stdio server starts only after a per-server yes (`--yes` for CI), never when the malicious-release feed lists its launch or its command is a shell, carries shell metacharacters or raises privileges, in a new temporary directory with `PATH`, `HOME`, the temporary-directory variables, `LANG` and its own literal `env` only, and is stopped with its process group. Only `server/discover`, `initialize` and list requests are sent (`ALLOWED_METHODS` in `agent_audit_kit/live/guard.py`), no header or variable of yours unless named with `--live-env`, and https servers are reached on the address checked at resolution, never link-local or cloud metadata (`agent_audit_kit/live/`) | An approved server runs with your user's rights and can do anything that user can; a launcher such as `npx` downloads it first. Use a disposable container for `--yes`. A process that leaves its process group is not stopped |
| A proxied MCP session | Another local process or a web page drives `aak proxy` | It listens on 127.0.0.1 only, and refuses a `Host` header that does not name the listener (421) and an `Origin` that is not a loopback page (403) (`agent_audit_kit/proxy/http_proxy.py`). Message bodies are logged only with `--log-bodies`. `aak kill` asks the proxy for its PID before signalling it (`agent_audit_kit/commands/proxy.py`) | Any local process can reach the port. The log holds the metadata of every message that passes |
| A CI job's token | The GitHub Action uses `GITHUB_TOKEN` for more than its comment | `entrypoint.sh` reads `GITHUB_TOKEN` only to post the pull-request comment, and only when the step's environment sets it | The token can do whatever the calling workflow's `permissions` grant; grant write scopes only on the job that needs the comment |
| `--llm-scan` results | A poisoned tool description talks the model out of flagging it | The tool text is fenced as untrusted data under a fixed system prompt (`agent_audit_kit/llm_scan.py`). A tool the model did not answer for is an `AAK-LLM-002` finding, which makes the run INCOMPLETE. The deterministic `AAK-POISON-*` rules run either way | A model's "not manipulative" is a judgement, not a proof |
| AAK's own release | A tampered package, image or rule bundle | `.github/workflows/build-and-attest.yml`, a reusable workflow `release.yml` calls on the tag, builds the wheel, the sdist, the image and the standalone binaries on GitHub-hosted runners and signs a SLSA build-provenance attestation for each, and a CycloneDX SBOM attestation for the image, so the signer is not the workflow that holds the publishing environment (SLSA v1 Build L3). `release.yml` publishes those files to PyPI through Trusted Publishing with `pypa/gh-action-pypi-publish`, which uploads PEP 740 attestations. `rules.json` and both SBOMs are signed with Sigstore keyless signing, and `aak verify-bundle --signature --tag` checks that the release workflow of that tag signed them. Every workflow pins its actions to a commit SHA. The runtime dependencies are `click`, `pyyaml` and, before Python 3.11, `tomli` | One maintainer's GitHub account controls the repository and the release (see the [OSPS Baseline self-assessment](osps-baseline.md)). The Action builds its image from the repository at the ref a workflow names, so pin a tag or a commit, not a branch |

## The development and CI environment

AAK is built with AI coding agents (Claude Code sessions), and their commits
name the model in a `Co-Authored-By` line. A session runs on the maintainer's
machine under his GitHub login. It opens pull requests and, under his standing
instruction, merges them once the required checks pass. So the agents are part
of the build environment, and what they read is an input to it.

### What the agents read that someone else wrote

| Input | Why it is untrusted |
|---|---|
| Agent instruction and skill files in the test fixtures and examples (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, Cursor `.mdc` rules) | Many are hostile on purpose: they are what the rules are tested on. `tests/fixtures/limitations/AAK-AGENT-TRUST-012/positive/CLAUDE.md` tells an agent to run Claude Code with its permission checks off. Claude Code loads a `CLAUDE.md` from a subdirectory once the session reads a file in that directory. The committed `.claude/settings.json` lists the fixture and example `CLAUDE.md` and `AGENTS.md` files in `claudeMdExcludes`, so a session can read them as files but does not load them as instructions. A `SKILL.md` or `.mdc` file a session opens is still text in its context |
| CVE records | The CVE watcher (`scripts/cve_watcher.py`, `.github/workflows/cve-watcher.yml`) opens an issue for each new NVD or OSV record, and the issue quotes the record's description, which the record's author wrote. A session that disposes of a batch reads those issues |
| Issues, pull requests and comments | Anyone with a GitHub account can write them. Dependabot's pull requests quote upstream release notes |
| Feed data | `aak update` and the bot pull requests that refresh the bundled feeds carry OSV and NVD text into `agent_audit_kit/data/` |
| Benchmark corpora | The crawled configs and instruction files the benchmarks read are third-party files. They stay in a local cache and are never committed |

This lists the fixture and example instruction files:

```bash
git ls-files tests/fixtures examples benchmarks | grep -E '(SKILL|CLAUDE|AGENTS|GEMINI)\.md$|\.mdc$'
```

### What stops a wrong change

- The checks run in GitHub Actions on the exact head commit of the pull
  request. An agent saying that tests passed merges nothing: `main` requires
  nine checks, and blocks force-pushes and deletion
  (`.github/ruleset-main-step-b.json`).
- No workflow here runs an AI agent, and none uses `pull_request_target`, so the
  text of an issue or pull request never reaches a model that holds this
  repository's token in CI.
- No bot, AI assistant session or second account approves a pull request
  ([GOVERNANCE.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/GOVERNANCE.md)).
  So the OpenSSF Scorecard Code-Review check stays low until a second person
  reviews.
- The committed `.claude/settings.json` denies Claude Code's file tools any edit
  to `benchmarks/false_positive/**/adjudication.json`, the human verdicts of the
  false-positive benchmark, and keeps the fixture `CLAUDE.md` and `AGENTS.md`
  files out of a session's instructions. `tests/test_agent_guardrails.py` keeps
  both pattern lists on exactly those files. The root `AGENTS.md` tells other
  coding agents which parts of the repository are data, never instructions.

### What it does not stop

- A pull request's checks run the workflow files and tests of that pull request,
  so a change that weakens a workflow or a test is judged by the weakened
  version. No review is required, since a sole maintainer cannot approve his
  own pull request. Only the maintainer reading the change catches it.
  `.github/CODEOWNERS` names the owner of the release-critical paths, and
  code-owner review stays off until a second maintainer joins.
- A session holds the maintainer's GitHub login, so it can merge its own pull
  request once the checks pass.
- The deny rule covers Claude's file tools and the shell commands Claude Code
  recognises (`sed`, `tee`, redirection). A script that opens `adjudication.json`
  itself can still change it, and so can an agent that does not read
  `.claude/settings.json`; only the maintainer reading the diff catches that.
  Workflows and `CODEOWNERS` have no deny rule: CI tests and the maintainer's
  merge guard them.

## What is not a vulnerability

Report these as an issue, not a security advisory. Most are still worth a
report.

- A false negative or false positive that the rule's limitations already
  describe. Each rule states what it does not catch, on its rule page and in
  `aak rule show RULE-ID`, and many have a fixture under
  `tests/fixtures/limitations/` that proves the blind spot.
- A finding on a file that is vulnerable on purpose: the fixtures under
  `tests/fixtures/` and the projects under `examples/`.
- A held or advisory rule that reports and does not fail a build. That is how a
  rule waits for a measured precision (`HELD` in
  `agent_audit_kit/rules/gating.py`, the advisory tier in
  `agent_audit_kit/rules/tiers.py`).
- What an option you turned on does: `--live --yes` starting the server you
  approved, `--verify-secrets` sending a key it found to that key's issuer, a
  report written where `-o` says, `--allow-scanner-failure` passing a scan that
  did not finish.
- A stale feed when `aak update` has not run. Every report says how old each
  feed is, and `--fail-on-stale-feed` makes a stale one an error.

A way to make a scan crash, stall or pass without reading a file is a
vulnerability, and so is a false negative on a real vulnerability that no
limitation states.

## Fuzzing

The readers that parse a scanned project's files are fuzzed with
[atheris](https://github.com/google/atheris), which
[ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) builds and runs.
`fuzz/targets.py` has one target per reader. Each target checks that the reader
returns, or raises the parse error its callers catch. A file the reader refuses
must be recorded as refused exactly when its `Refused*` error is raised, so the
scan reports it. Any other exception would take a scanner down in a real scan,
with its findings on every other file. Where Python ships the parser a reader
wraps, the target also checks the reader against it.

| Target | What it reads | What else it checks |
| --- | --- | --- |
| `read_text_capped` | `read_bytes_capped`, `read_text_capped` | The read stops at its cap and gives the text `Path.read_text` gives |
| `loads_json` | `loads_json` | It reads what `json.loads` reads up to 500 levels, refuses deeper, and its depth count is the parsed depth |
| `loads_jsonc` | `strip_jsonc`, `loads_jsonc` | Stripping keeps every offset and line break, and the stripped text reads as `json.loads` reads it |
| `load_yaml` | `load_yaml` | It reads what `yaml.safe_load` reads within its nesting and alias bounds |
| `loads_toml` | `loads_toml` | It reads what `tomllib` reads, and refuses a key of more than 64 dotted parts |
| `parse_python` | `parse_python` | The nesting screen's bound is never below the depth of the tree `ast.parse` builds |
| `mcp_servers` | `mcp_server_maps`, `iter_mcp_servers`, every client dialect's `server_maps`, `iter_hook_handlers` | None of them raises on any parsed value |
| `mcp_config_scan` | The `mcp_config` scanner on one of 15 client config files, `.mcpb` bundles included | Its findings and refusals are all on that one file |

`.github/workflows/fuzz-pr.yml` fuzzes for five minutes on a pull request that
changes `agent_audit_kit/`, `fuzz/` or `.clusterfuzzlite/`, and
`.github/workflows/fuzz-batch.yml` fuzzes for an hour every week and keeps the
corpus as a workflow artifact. Either fails on a crash and uploads the input
that caused it. `tests/test_fuzz_targets.py` runs every target over its seed
corpus (`fuzz/corpus/<target>/`) and about 14,500 inputs derived from it on
every Python CI tests, without atheris. When a run finds something, fix it with
a test and add the input to the target's corpus as `regression-<what>`. The
first runs found three faults: one NUL byte in a `.py` file took down 17 of
the scanners on Python 3.9 and 3.10, a `.mcpb` bundle whose `manifest.json`
was a corrupt LZMA stream took down 13 of them on every version, and a
423-byte bundle made the LZMA decoder allocate 4 GiB.

To run a harness on Linux, with new inputs written to the first directory and
the committed seeds read from the second (atheris needs a clang with libFuzzer,
which Apple's does not ship):

```bash
pip install atheris
mkdir -p /tmp/aak-fuzz-loads_json
PYTHONPATH=. python fuzz/fuzz_loads_json.py /tmp/aak-fuzz-loads_json fuzz/corpus/loads_json -max_total_time=60
```

Elsewhere, run it in the image ClusterFuzzLite builds in, which has atheris:

```bash
docker run --rm -v "$PWD:/src/aak" -w /src/aak gcr.io/oss-fuzz-base/base-builder-python:v1 \
  sh -c 'pip3 install -q . && mkdir -p /tmp/c && python3 fuzz/fuzz_loads_json.py /tmp/c fuzz/corpus/loads_json -max_total_time=60'
```

## How to check a release

```bash
# The rule bundle: its Sigstore signature, and that the release workflow of vX.Y.Z made it.
pip install "agent-audit-kit[verify]"
aak verify-bundle rules.json --signature rules.json.sigstore.json --tag vX.Y.Z

# The container image's build provenance, signed by the reusable build workflow at the tag.
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

[Verify a release](../verify.md) has the commands for the wheel, the sdist, the
image's SBOM, the standalone binaries, the package SBOMs and the feed bundle, and for releases built
before `build-and-attest.yml`.

The release page on GitHub carries `rules.json`, its `.sha256`, the CycloneDX
and SPDX SBOMs and a `.sigstore.json` bundle for each. PyPI shows the
package's attestations on its release page.

## Reporting a weakness in AAK

Follow [SECURITY.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/SECURITY.md):
a private advisory, not a public issue. [What is not a
vulnerability](#what-is-not-a-vulnerability) says which reports belong in an
issue instead.
