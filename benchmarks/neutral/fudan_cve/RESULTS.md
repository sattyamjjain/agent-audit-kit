# Fudan CVE ground truth: AAK's recall with and without its CVE pins

**Status: waiting** (checked 2026-12-19). No run has been made, so this page states no rate.

There is no `run.py` here yet: a run needs the list of affected servers, and the list is not
public. `make neutral-fudan-cve-check` holds this page and `results.json` to each other (status,
date, the CVE table and the analysis plan's hash) until it is.

## Why it waits

The study is arXiv 2607.11086 v1 (Chen et al., Fudan University and the Shanghai Innovation
Institute, submitted 2026-07-13). It ran eight MCP scanners over live MCPZoo servers and scored
their recall against CVE ground truth. Its Appendix D, Table 10, lists ten CVEs and how many MCPZoo
servers each one affects; the paper states 38 affected servers in all. AAK was not one of the eight
scanners.

A recall run needs three things the paper does not give:

- **The servers.** Neither their repositories and paths nor their versions, commits or snapshot
  dates are in the paper, its HTML version or its Hugging Face page.
- **An artifact.** None was found (the searches are listed below). The paper links a query
  interface whose address redirects to a plain-HTTP host named by an IP address. That redirect was
  not followed.
- **Open access to MCPZoo**, the dataset the servers come from. Its own paper (arXiv 2512.15144,
  section III-C) grants access by request, endorsed by a faculty member or a researcher in a
  permanent position, and forbids redistribution and commercial use.

So the list has to come from the authors. Sattyam sent them a request on 20 Dec 2026; its text
stays outside the repository. Accepting MCPZoo's terms is his call too, including whether AAK's use
is non-commercial in their sense.

## What was checked (2026-12-19)

- https://arxiv.org/abs/2607.11086 and https://arxiv.org/html/2607.11086: Table 10 read; no server
  list and no artifact link.
- https://huggingface.co/papers/2607.11086: no repository or project page listed.
- Hugging Face dataset search for MCPZoo and for datasets citing either paper: none.
- GitHub repository search for "MCPZoo", "2607.11086" and "mcp zoo fudan": one unrelated
  repository, nothing from the authors.
- The query-interface address: a request that did not follow redirects was answered with a
  redirect to a bare-IP plain-HTTP host, which was not followed.

## The ten CVEs (the paper's Appendix D, Table 10)

The ids, counts, risk types, severities and CVSS scores as the paper states them. The paper names
no affected server, and neither does this page.

| CVE | Affected MCPZoo servers | Risk type | Severity | CVSS |
|---|---:|---|---|---:|
| CVE-2025-53818 | 14 | Command Injection | HIGH | 8.9 |
| CVE-2025-66580 | 1 | Code Execution | CRITICAL | 9.6 |
| CVE-2025-68669 | 1 | Code Execution | CRITICAL | 9.6 |
| CVE-2026-22793 | 1 | Code Execution | CRITICAL | 9.6 |
| CVE-2026-25546 | 9 | Command Injection | HIGH | 7.8 |
| CVE-2026-25650 | 12 | Credential Leakage | MEDIUM | 6.6 |
| CVE-2026-27825 | 8 | Credential Leakage | HIGH | 8.0 |
| CVE-2026-33946 | 1 | Code Execution | HIGH | 8.2 |
| CVE-2026-33980 | 6 | Prompt Injection | HIGH | 8.3 |
| CVE-2026-39884 | 14 | Command Injection | HIGH | 8.3 |

The per-CVE counts sum to 67, more than the 38 servers, because one server can be affected by more
than one of the ten.

Before any run, on 2026-12-19: AAK's bundled advisory feed on `main` carries 7 of the ten ids, and
one rule cites one of them. The feed snapshot the benchmarks scan against
(`benchmarks/feed_snapshot/`, taken 2026-12-06) carries none of the ten.

## Analysis plan (pre-registered)

Written on 2026-12-19, before the list exists here and before any run. `results.json` records this
section's SHA-256 (`plan_sha256`, computed by `benchmarks/adjudication.py` `section_sha256`), and
`make neutral-fudan-cve-check` fails if a word of it changes, so the plan cannot be fitted to the
result.

1. **Population.** The affected servers as the authors supply them, each with its repository, its
   path and the commit or download date it was taken at. Each server's tree is fetched at that
   commit, or at the last commit on or before that date, into the user cache, never into the
   repository. A server that cannot be fetched is listed as unavailable with its reason and left
   out of the denominator, and the number left out is published beside the rate. If the list
   differs from the paper's counts (38 servers, the per-CVE counts above), the list as supplied is
   used and the difference is reported.
2. **Scan.** Each tree is scanned with `engine.run_scan` as `aak scan` runs by default: every rule,
   no `--llm-scan`, no `--live`, no user config. The scan runs inside
   `benchmarks/feed_snapshot.pinned_feeds()`, with an empty HOME. Nothing in a tree is run,
   installed or built. AAK is the `main` commit of the run day, recorded with its version and the
   SHA-256 of its package.
3. **Hit.** A server and CVE pair is detected when the scan of that server raises at least one
   finding at MEDIUM or above that either (a) cites the CVE id, in its rule's CVE references or in
   its message, or (b) sits in a file that the CVE's fix changes, taken from the fix commit that
   the CVE's NVD or GitHub advisory record links. A pair whose records link no fix commit is judged
   on (a) alone, and the number of such pairs is published. The same counts at HIGH or above, the
   floor `--ci` gates on, are published beside them.
4. **Pins off.** Each tree is scanned a second time with `run_scan(exclude_rules=...)`, so the
   engine's stand-down passes run as they would for a user who excludes these rules; the pins are
   not filtered out of the first scan afterwards. The excluded set is
   `agent_audit_kit.rules.pins.pin_rule_ids()` if that module exists at the run's commit, else
   every rule id the four pin tables emit (`agent_audit_kit/scanners/mcp_cve_pins_2026_07.py`
   `_PINS` and `_REPO_PINS`, `container_image_pins.py` `_PINS`, `jvm_mcp_sdk_pins.py` `_PINS`). In
   both cases every `AAK-KNOWN-VULN-*` rule is excluded too: a match against the advisory feed is a
   hit by construction for any CVE the feed carries. `results.json` records which source was used,
   the excluded ids and their SHA-256.
5. **Rates.** Recall is detected servers over the servers in the denominator, a server counting as
   detected when any of its pairs is. It is published twice, pins on and pins off, each with its
   Wilson 95% interval. Pair-level recall (detected pairs over pairs) and a per-CVE table of pairs
   and detected pairs, pins on and off, are published beside it.
6. **Labels.** Held out: yes for both readings. No AAK rule has been changed with this list in
   view, and none is changed in response to the result until the result is merged. Tuned: yes for
   pins on, because the pins and the feed carry these CVEs' records by construction; no for pins
   off.
7. **Failures.** A tree whose scan reports `AAK-INTERNAL-SCANNER-FAIL` stays in the denominator and
   counts as not detected unless a hit exists anyway; the number of incomplete scans is published.
   A run that fails as a whole is recorded on this page as failed, with its reason, and a later
   re-run says that it is one.
8. **Publication.** Only counts, rates and CVE ids are committed: no server, repository, path or
   commit (this programme's rule, and MCPZoo's no-redistribution term). The list and the trees
   stay in the user cache. The paper's own figures appear only as the paper's, with its link and
   date, as its run on its harness. AAK's rate is not ranked against them, because the paper
   scores its scanners its own way (its Appendices C and D), not by this hit rule.

## History

| Date | Status | Note |
|---|---|---|
| 2026-12-19 | waiting | Server list not public; request to the authors drafted and parked; plan pre-registered. |
| 2026-12-20 | waiting | Sattyam sent the request to the authors. |
