---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: MASTER-PLAN R13 and K13, 6 Dec 2026; `--probe-tls` lane, 5 Dec; #55 config-key registry; shipped in 0.7.0
---
Keys that decide where a scan writes, what it starts or connects to, or that findings are ignored are
command-line or environment only (`repo_settable=False`): `-o`/`output`, `--probe-tls`, every `--live*`,
`--yes`, `--org-policy`, `--allow-policy-fetch`, `--require-policy-sha256`, `--extra-report`,
`--no-suppressions`, `--create-baseline`. Such a key in `.agent-audit-kit.yml` is ignored with a
warning. Every new network flag is command-line only. A `gate:` value that loosens is ignored with a
note.

`verify-secrets` and `llm-scan` predate the rule and are still settable from a config; changing that is
Sattyam's open call.

Why: the config file can ship with the scanned repository. `--probe-tls` connects to hosts and ports the
repository names, so a config key would let a repository make a CI runner port-scan its network. An
`output:` key would let it choose where AAK writes. The offline promise must not erode one key at a time.
