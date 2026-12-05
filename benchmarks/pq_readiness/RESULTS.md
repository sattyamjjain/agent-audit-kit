# Post-quantum readiness rules: precision receipts — AgentAuditKit

> Derived by [`measure.py`](measure.py) from [`verdicts.json`](verdicts.json) and the
> files [`manifest.json`](manifest.json) pins, retrieved from GitHub on **2026-12-05
> (UTC)** and scanned with the rules as they ship (7e36ca41). Offline once the cache
> is filled, deterministic, no LLM. Reproduce:
> `python benchmarks/pq_readiness/measure.py --fetch` (network, once), then
> `measure.py --check`. File contents are not committed; the manifest pins each file
> by repository, commit, path and git blob SHA, and `--fetch` refuses a file whose
> blob differs.

## Result

Every finding the seven static `AAK-PQC-*` rules raise on the frozen sample was read
and judged: **149 findings on 184 repositories**. Precision here means the rule read
the file right: the setting is what the evidence says, and it removes the hybrid key
exchange or caps TLS as the rule says (for the two INFO rules, the Agent Card or
certificate is what the evidence says).

| Rule | Hits | TP | FP | Precision | Wilson 95% |
|------|-----:|---:|---:|----------:|------------|
| `AAK-PQC-KEX-001` | 30 | 30 | 0 | 100.0% | [88.6%, 100.0%] |
| `AAK-PQC-KEX-002` | 48 | 48 | 0 | 100.0% | [92.6%, 100.0%] |
| `AAK-PQC-KEX-003` | 23 | 23 | 0 | 100.0% | [85.7%, 100.0%] |
| `AAK-PQC-KEX-004` | 9 | 9 | 0 | 100.0% | [70.1%, 100.0%] |
| `AAK-PQC-KEX-005` | 0 | 0 | 0 | n/a | n/a |
| `AAK-PQC-JOSE-001` | 35 | 35 | 0 | 100.0% | [90.1%, 100.0%] |
| `AAK-PQC-CERT-001` | 4 | 4 | 0 | 100.0% | [51.0%, 100.0%] |

Three rules have too few hits here to say much. `AAK-PQC-CERT-001` raises 4, on 2
repositories, and its interval reaches down to 51.0%; `AAK-PQC-KEX-004` raises 9;
`AAK-PQC-KEX-005` raises none. For those three the sample says how rarely the rule
fires in MCP and agent repositories, not how precise it is.

The interval treats each hit as independent. Hits cluster by repository (seven of
`AAK-PQC-KEX-003`'s come from one file), so read the per-rule repository counts in
[`results.json`](results.json) beside it. A true positive in test code is still a true
positive: each verdict also records where the file sits (`app`, `example`, `test`,
`vendored`, `docs`), and the sections below give that split, which bears on severity
more than precision does.

## Before and after the fixes

The first run (3e61845e, results committed in b3461948) found two false-positive
shapes and a cluster of test-code hits. The rules were fixed and the same sampled
files scanned again at 7e36ca41.

| Rule | 3e61845e hits | TP | FP | Precision | 7e36ca41 hits | TP | FP | Precision |
|------|-----:|---:|---:|----------:|-----:|---:|---:|----------:|
| `AAK-PQC-KEX-001` | 41 | 41 | 0 | 100.0% | 30 | 30 | 0 | 100.0% |
| `AAK-PQC-KEX-002` | 48 | 48 | 0 | 100.0% | 48 | 48 | 0 | 100.0% |
| `AAK-PQC-KEX-003` | 24 | 22 | 2 | 91.7% | 23 | 23 | 0 | 100.0% |
| `AAK-PQC-KEX-004` | 9 | 9 | 0 | 100.0% | 9 | 9 | 0 | 100.0% |
| `AAK-PQC-KEX-005` | 0 | 0 | 0 | n/a | 0 | 0 | 0 | n/a |
| `AAK-PQC-JOSE-001` | 35 | 35 | 0 | 100.0% | 35 | 35 | 0 | 100.0% |
| `AAK-PQC-CERT-001` | 10 | 4 | 6 | 40.0% | 4 | 4 | 0 | 100.0% |

- **`AAK-PQC-KEX-003`** read a Go tuple assignment by its first value:
  `config.MinVersion, config.MaxVersion = tls.VersionTLS12, 0` was reported as a cap
  at 1.2 (MaxVersion is 0, no cap), and `= tls.VersionTLS10, tls.VersionTLS11` as a
  cap at 1.0 (it is 1.1). It now pairs the names and values by position: the first
  is no longer reported, the second is reported as the cap at 1.1 it is.
- **`AAK-PQC-KEX-001`** reported a rustls ring provider installed only in Rust test
  code: 10 hits in `#[cfg(test)]` blocks of `src/` files and 1 in a `src/tls/tests.rs`
  module, which the test-file skip did not see. It now skips Rust test code, and
  those 11 hits are gone; nothing it still reports moved.
- **`AAK-PQC-CERT-001`** reported the roots of trust stores kept one root per file:
  5 Matter PAA roots from a directory of 228 self-issued certificates, and Amazon Root
  CA 3 vendored beside its sibling roots. It now stands down on a directory holding 11
  or more self-issued certificates, on Mozilla's P-256 roots by fingerprint, and on
  test, fixture and example paths. All 6 false positives are gone, and so are 2 test
  CAs (under `tests/fixtures/` and `testdata/`) that the first run counted as true.

Because the fixed `AAK-PQC-CERT-001` counts certificates per directory, each of its
sampled files now travels with the other certificate files of its directory: the
sample grew from 643 to 888 files, 223 of the new ones in the Matter directory. On
this larger sample the old rules (3e61845e) raise 235 `AAK-PQC-CERT-001` hits: the 10
above, 223 more Matter roots of the same trust-store shape, and the 2 root CAs of a
demo deployment described below, which both versions report.

## What the hits are

**`AAK-PQC-KEX-001`** (30 hits, 28 repositories, all read right). 22 are a rustls ring
provider (`ring::default_provider()`), 6 a Go `CurvePreferences` list and 2 a Node
`ecdhCurve` string. 28 sit in code the project runs, mostly Rust MCP servers and
clients that install ring as the process's default provider before building an HTTPS
client; one is a spike binary and one a Go fixture server built to serve a
classical-only handshake.

**`AAK-PQC-KEX-002`** (48 hits, 40 repositories, all read right). Every hit is the
go.mod arm: a main module whose `go` line is 1.20 to 1.23 (33 of them 1.23), most of
them Go MCP servers on `mark3labs/mcp-go` or `metoro-io/mcp-golang`. Each was checked
against the repository's full tree at the pinned commit: the cited line is the `go`
line, every main package the evidence names has a non-test file declaring `package
main`, its nearest go.mod is the cited one, no go.work sits at or above it, and the
go.mod has no `godebug` line. 40 are in programs the project ships, 7 in a Go
learning repository and 1 in a test server. No file in the frame set `GODEBUG` to turn
ML-KEM off: every file naming `tlsmlkem` or `tlssecpmlkem` was Markdown, a comment, a
string literal, a test, a binary's strings dump or a vendored copy of Go's own
`crypto/tls`.

**`AAK-PQC-KEX-003`** (23 hits, 15 repositories, all read right). 19 are in code the
project runs, and most are deliberate: a 3D printer's FTPS link, an IPP printer
backend, an IEEE 2030.5 client, a government API host, and TLS probes in
fingerprinting and posture tools. 3 are in test fixtures or conformance checks and 1
in a vendored MITM proxy library.

**`AAK-PQC-KEX-004`** (9 hits, 6 repositories, all read right): 3 nginx
`ssl_ecdh_curve` lists (`secp384r1`, `prime256v1`, `X25519:prime256v1:secp384r1`), 3
nginx `ssl_protocols TLSv1 TLSv1.1 TLSv1.2` lines in three server blocks of one file,
and 3 Traefik `curvePreferences` lists. One is in a documented sample config, one in
a deploy template.

**`AAK-PQC-KEX-005`** (no hits). Code search returned 497 files under names the rule
reads (`sshd_config*`, `ssh_config*`, `.ssh/config`) for `KexAlgorithms`; 2 sit in
MCP or agent repositories, and the one real config lists `mlkem768x25519-sha256`
first.

**`AAK-PQC-JOSE-001`** (35 hits, 26 repositories, all read right). Every hit is a
top-level `signatures[]` entry whose protected header names ES256 (17), EdDSA (15) or
ES256K (3); no card in the sample used an `algorithms` list, and none also carried an
ML-DSA signature. 21 are cards a project serves (`.well-known/agent-card.json` and the
like), 8 are test fixtures and 6 are examples or demos.

**`AAK-PQC-CERT-001`** (4 hits, 2 repositories, all read right). Two are the
self-signed P-256 root CAs of a demo deployment, in one file beside the MCP server
certificates one of them issues: the kind of CA the rule is for. The other two are a
test root and a test intermediate under a `test-certs/` directory, a name the rule's
list of test paths does not include.

## False negatives

96 sampled files matched a rule's search tokens and raise nothing for it; each was
read. None is a false negative within the rule's stated scope: 88 are correct
silences (documentation, tests and test paths the rules skip as stated, lists that
keep a hybrid, configs that include TLS 1.3, Go source a config rule does not read,
leaf or RSA certificates, trust stores and public roots, cards signed with HMAC or an
unregistered `alg`), and 8 fall outside a stated limitation:

- `AAK-PQC-KEX-001`: three group lists held in a variable, a parsed flag or built at
  run time (literals only, as stated).
- `AAK-PQC-KEX-003`: `maxVersion: "TLSv1.2" as const` in TypeScript (the value is not
  the whole literal), and `setattr(ctx, "maximum_version", ssl.TLSVersion.TLSv1_2)` in
  Python (not one of the forms read).
- `AAK-PQC-KEX-004`: an install script that writes an nginx config with
  `ssl_ecdh_curve secp384r1` (scripts are not read, as stated).
- `AAK-PQC-KEX-005`: a security guide recommending a classical-only `KexAlgorithms`
  line (Markdown is not an SSH config).
- `AAK-PQC-JOSE-001`: an ES256-only card under `build/`, a directory AAK skips
  everywhere; the rule's limitation does not say so.

14 of the 96 are files the first run reported and the fixed rules now pass over by
design: 8 certificates (the Matter roots, Amazon Root CA 3, two test CAs) and 6 Rust
files whose ring provider is installed only in test code.

## Method

**Frame.** 58 legacy code-search queries (GET only, paced for the 10 a minute budget;
each query, its date and GitHub's `total_count` are in the manifest), built from the
tokens each rule reads: `set_ecdh_curve`, `ecdhCurve`, `CurvePreferences`,
`kx_groups`, `ring::default_provider`, `tlsmlkem`, a Go MCP SDK in `go.mod`,
`maximum_version`, `OP_NO_TLSv1_3`, `maxVersion`, `TLSv1_2_method`, `tls-max-v1.2`,
`MaxVersion`, `ssl_ecdh_curve`, `ssl_protocols`, HAProxy, Caddy, Envoy, Traefik and
OpenSSL group settings, `KexAlgorithms`, Agent Card `signatures` and `algorithms`, and
`.pem`/`.crt` files under an `mcp` or `a2a` path. Search ranks by best match, so the
frame is what search returned, not a random draw from GitHub. Each hit was fetched at
its commit, its git blob SHA checked, and kept only if its text holds the arm's token
(code search ignores punctuation); a file holding a `PRIVATE KEY` block was dropped in
memory and never written.

**MCP or agent projects only.** A repository is in the frame when its name contains
`mcp` (the owner's name does not count), a root manifest declares an MCP SDK (AAK's
own `declares_mcp_sdk`), a root go.mod requires a Go MCP SDK, a root Cargo.toml names
`rmcp`, or the file is an Agent Card: 569 repositories and 832 token files. A copy of
AAK itself, whose fixtures are written to fire, is left out, and so are the 37
certificate files the `AAK-PQC-CERT-001` lane read while writing that rule.

**Sample.** Every in-frame repository was frozen with its gate context (root
manifests, every go.mod and go.work, and for a go.mod hit the module's `main.go` and
top-level Go files) and scanned at 3e61845e. Per rule, up to 40 files the rule fired
on were kept, at most 5 from one repository, taking the lowest SHA-256 of seed,
repository and path (seed in the manifest); then up to 10 silent files, at most 2 per
repository, for the false-negative review, plus every real SSH config in the frame.
The draw was made once and kept: the fixes change which sampled files fire, not which
are sampled. Each kept file travels with its repository's context, and each
`AAK-PQC-CERT-001` file with the certificate files of its directory, so the published
sample is 888 files, 212 of them sampled.

**Scan.** `measure.py` scans each frozen copy with the real engine and keeps the
`AAK-PQC-*` findings; `aak scan <dir> --format json --severity info` on the same
copies gives the same 149 findings with the same evidence. Head: feat/pqc-readiness
at 7e36ca41. `AAK-PQC-RUNTIME-001` was not integrated yet, and `AAK-PQC-PROBE-001`,
which needs the network, is not measured.

**Adjudication.** Each finding was read in its file; certificates were decoded with
`openssl x509`, Agent Card signature headers were base64url-decoded, and the go.mod
findings were checked against the full tree as described above. One rater (Claude, as
lane G of the post-quantum work, for the maintainer), no second reading, so no
inter-rater statistic.

## Limitations

- **Search, not a census.** The frame is the top of best-match rankings for each
  query, and the MCP test reads names and root manifests: an MCP project whose name and
  root manifests say nothing is missed, and a name can mislead (in one sampled
  repository, MCP stands for the Maritime Connectivity Platform).
- **Frozen copies are partial.** A copy holds the sampled files and the gate context,
  not the whole repository, so findings a full scan would raise elsewhere are not
  measured, and a stand-down that reads the rest of a repository sees only what was
  frozen.
- **Reading, not exposure.** Whether a program makes TLS connections at all, which
  peers it talks to, or whether a test-only setting reaches production is not judged;
  `where` records the last.
- **Hits are clustered**, see above; one rater; one snapshot at the pinned commits.

## History

| Run | Head | Files | Findings | FP | Note |
|-----|------|------:|---------:|---:|------|
| 2026-12-05 | 3e61845e | 643 | 167 | 8 | First run (results in b3461948). Two FP shapes: KEX-003 Go tuple assignment, CERT-001 one-root-per-file trust stores; 11 KEX-001 hits in Rust test code. |
| 2026-12-05 | 7e36ca41 | 888 | 149 | 0 | The rules after both fixes. CERT-001 sample files gained their directories' certificate files as context. |
