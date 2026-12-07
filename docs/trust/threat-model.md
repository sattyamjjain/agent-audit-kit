# Threat model

This page is about AgentAuditKit itself: what an attacker could do to the
machine that runs it, to the verdict it gives, or to the data it handles, and
what the code does about each. It is not about the agent pipelines AAK scans;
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
| The machine | A hostile file exhausts memory or CPU: a huge file, deep nesting, a YAML alias bomb, a line built to make a regular expression slow | Capped readers and refusing parsers in `agent_audit_kit/scanners/_helpers.py`. A refused file becomes an `AAK-INTERNAL-SCANNER-FAIL` finding and the run exits 1 as INCOMPLETE. `tests/test_stalls_line_lookups.py` and `tests/test_bounded_reads.py` time and size the readers on crafted inputs | A reader added without a stall test, or a read that goes around the capped readers. Caps bound each file, not the number of files, so a repository with a very large number of files still takes long to scan |
| The machine | A scanned file runs code during the scan | Scanners parse (Python's `ast`, `yaml.safe_load`, JSON, TOML, regular expressions) and never import, run or install project code. Python source past a nesting bound is refused before `ast.parse`, which runs where a parser crash cannot take the process down (`parse_python` in `agent_audit_kit/scanners/_helpers.py`) | `--diff` and `aak suggest --auto-pr` run `git` in the scanned directory, and git reads that directory's `.git/config`, where some settings (`core.fsmonitor`, for one) make git run a command. A clone does not carry the remote's `.git/config`; a directory that arrived with its own `.git/` (an archive, a shared volume) can. Do not use `--diff` there |
| The verdict | The scanned repository's own `.agent-audit-kit.yml` narrows the scan (`rules`, `exclude-rules`, `ignore-paths`, `severity`), sets `fail-on: none`, adds waivers or names a baseline that accepts its findings | `--config FILE` reads your file instead of the repository's. `--no-suppressions` ignores `aak-ignore` comments, waivers and the baseline. A waiver needs a reason, an owner and an `expires` date, and its finding reopens after that date. This repository puts its own `.agent-audit-kit.yml` and `.aak-baseline.json` under code-owner review (`.github/CODEOWNERS`) | A pull request that edits the config changes that run's verdict unless the CI job passes `--config` or `--no-suppressions`, or a code owner reviews the file. The GitHub Action has no input for `--no-suppressions` |
| The verdict | Text an agent reads (a tool description, a skill, an instruction file) carries its own `aak-ignore` comment | The rules that judge such text, and the malicious-feed rules, accept only a waiver or the baseline, never an inline comment (`CONTENT_RULE_IDS` in `agent_audit_kit/suppression/policy.py`). `tests/test_suppression_policy.py` fails when a rule in those scanner modules is missing from the set | A content rule added to a scanner module the policy does not list |
| The verdict | A scan that did not read everything passes as clean | A crashed scanner, a refused file, a tool `--llm-scan` did not analyze and a server `--live` could not list are findings that no filter, severity floor or suppression drops (`INCOMPLETE_RULE_IDS` in `agent_audit_kit/models.py`), and the run exits 1 | `--allow-scanner-failure` turns that exit off. Some scanners skip a file over their own size cap without a finding |
| The verdict | A stale or altered feed hides a malicious release or a vulnerable version | `aak update` downloads over HTTPS from fixed hosts (`agent_audit_kit/vuln_db.py`, `agent_audit_kit/malicious_feed.py`, `agent_audit_kit/nvd_feed.py`). Every console, JSON and SARIF report says which copy of each feed was read and how old it is, and `--fail-on-stale-feed` exits 2 on a stale one. The release workflow refuses to publish when the bundled feeds are more than 2 days older than the tagged commit | The downloads carry no signature of their own: whoever can change OSV's export, NVD's answer or this repository's `main` branch changes the feed. A copy under `~/.agent-audit-kit/` is as trustworthy as that directory's permissions |
| Data on the machine | Data leaves through a network use | Every network use is in [Data handling](data-handling.md), and each is off by default except the GitHub Action's `update-feeds`. `--probe-tls` has no config key, so a repository cannot point it at hosts. `aak notify` reads its sinks (Slack, PagerDuty, Linear, Jira, Teams, a signed webhook), the environment variables their credentials and webhook URLs come from, and the Jira site and webhook URL they post to, only from the file `--config` names or `~/.agent-audit-kit/notify.yaml`; a `.aak-notify.yaml` in the scanned directory is never read, and alone it makes `aak notify` exit 2 before scanning (`resolve_notify_config` in `agent_audit_kit/integrations/notify.py`; `tests/test_integrations_notify.py` refuses a repository file naming every sink kind). Up to 0.6.39 `aak notify` read that file by default, so a scanned repository could name any of the operator's environment variables as the credential sent to PagerDuty or Linear. A sink's error names the variable or the server's answer with its credentials masked, never a value. The Jira sink refuses a site that is not https, since its token goes in every request; the webhook sink signs each request with HMAC-SHA256 over a timestamp and the exact body, so a receiver can refuse a forged or replayed one (`agent_audit_kit/integrations/sinks/`, `tests/test_notify_sinks.py`). `tests/test_trust_pages.py` fails on a module that connects without a row | `verify-secrets: true` and `llm-scan: true` in a repository's config turn those on: the first sends only keys found in that repository to their own issuers, and the second reaches only the local Ollama default. `aak notify --config` naming a file inside the checkout (a CI job that keeps its notify config in the repository) reads whatever a pull request puts there: keep that file outside the checkout or under code-owner review. Evidence quotes the scanned files, so an alert carries text the repository's author wrote: Slack and Teams render Markdown in it, so a link written there can show as a link in the alert (Jira gets it in a code block, the webhook as JSON) |
| Secrets in the scanned repository | A secret is copied into a report, an alert, a pull-request comment or a webhook | `Finding` masks credential values in its evidence and related-location messages whenever they are set (`agent_audit_kit/models.py`, `agent_audit_kit/redaction.py`), so every output gets the masked text. The secret rules quote only a prefix of the key | A credential in a shape the redactor does not know. Placeholders (`${VAR}`), host names, paths and hashes are left as they are on purpose |
| Files on the machine | A fix or a default output lands outside the project, or follows a link | `_write_inside_project` and `_replace_inside_project` in `agent_audit_kit/fix.py` refuse a symlink, a FIFO and a target outside the project; `aak fix`, `aak pin`, `aak install-precommit`, `aak integrate`, `aak pipelock import` and `aak report`'s default output write through them | A path given with `-o` or `--output` is written as given: it is the operator's choice |
| The machine | `--live` starts a server the scanned repository chose, or sends it something of yours | Off unless `--live` is on the command line; no config key turns it on. A stdio server starts only after a per-server yes (`--yes` for CI), never when the malicious-release feed lists its launch or its command is a shell, carries shell metacharacters or raises privileges, in a new temporary directory with `PATH`, `HOME`, the temporary-directory variables, `LANG` and its own literal `env` only, and is stopped with its process group. Only `server/discover`, `initialize` and list requests are sent (`ALLOWED_METHODS` in `agent_audit_kit/live/guard.py`), no header or variable of yours unless named with `--live-env`, and https servers are reached on the address checked at resolution, never link-local or cloud metadata (`agent_audit_kit/live/`) | An approved server runs with your user's rights and can do anything that user can; a launcher such as `npx` downloads it first. Use a disposable container for `--yes`. A process that leaves its process group is not stopped |
| A proxied MCP session | Another local process or a web page drives `aak proxy` | It listens on 127.0.0.1 only, and refuses a `Host` header that does not name the listener (421) and an `Origin` that is not a loopback page (403) (`agent_audit_kit/proxy/http_proxy.py`). Message bodies are logged only with `--log-bodies`. `aak kill` asks the proxy for its PID before signalling it (`agent_audit_kit/commands/proxy.py`) | Any local process can reach the port. The log holds the metadata of every message that passes |
| A CI job's token | The GitHub Action uses `GITHUB_TOKEN` for more than its comment | `entrypoint.sh` reads `GITHUB_TOKEN` only to post the pull-request comment, and only when the step's environment sets it | The token can do whatever the calling workflow's `permissions` grant; grant write scopes only on the job that needs the comment |
| `--llm-scan` results | A poisoned tool description talks the model out of flagging it | The tool text is fenced as untrusted data under a fixed system prompt (`agent_audit_kit/llm_scan.py`). A tool the model did not answer for is an `AAK-LLM-002` finding, which makes the run INCOMPLETE. The deterministic `AAK-POISON-*` rules run either way | A model's "not manipulative" is a judgement, not a proof |
| AAK's own release | A tampered package, image or rule bundle | `.github/workflows/build-and-attest.yml`, a reusable workflow `release.yml` calls on the tag, builds the wheel, the sdist, the image and the standalone binaries on GitHub-hosted runners and signs a SLSA build-provenance attestation for each, and a CycloneDX SBOM attestation for the image, so the signer is not the workflow that holds the publishing environment (SLSA v1 Build L3). `release.yml` publishes those files to PyPI through Trusted Publishing with `pypa/gh-action-pypi-publish`, which uploads PEP 740 attestations. `rules.json` and both SBOMs are signed with Sigstore keyless signing, and `aak verify-bundle --signature --tag` checks that the release workflow of that tag signed them. Every workflow pins its actions to a commit SHA. The runtime dependencies are `click`, `pyyaml` and, before Python 3.11, `tomli` | One maintainer's GitHub account controls the repository and the release (see the [OSPS Baseline self-assessment](osps-baseline.md)). The Action builds its image from the repository at the ref a workflow names, so pin a tag or a commit, not a branch |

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
a private advisory, not a public issue. A way to make a scan crash, stall or
pass without reading a file is in scope, and so is a false negative on a real
vulnerability.
