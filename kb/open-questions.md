# Open questions

Questions nobody has answered yet, each with who must answer it. When one is
answered, record the answer as a decision and delete the question here.

## Waiting on a decision

- **Should the MCP Security Index leave out a file at its maintainer's request, or a file that is not a
  config anyone runs?** The crawl's filename search also returns `.mcp.json.template`, `.example`,
  `.bak` and the like, and the Index grades them like any other file; it has no list of files it leaves
  out, so a dispute can correct a wrong finding but cannot take a file off the Index. Ruling R4 of
  19 Dec holds the Index's output as it is until Sattyam decides after legal advice. Ask: Sattyam.
  Raised 2026-12-19 by sattyamjjain.
- **May a CNA map row rest on other evidence when the package's npm page names no repository?** VulDB's
  CVE-2026-157062 names vendor claude-did-this, product MCPControl, version 0.2.0 (SSE transport with no
  authentication). npm's `mcp-control` 0.2.0 names no repository; its one maintainer is the npm user
  claude-did-this, the archived repository's package.json names `mcp-control` 0.2.0, and the tarball's
  `build/server.js` holds the `createHttpServer` the record names. The rule in
  `kb/areas/advisory-feeds.md` (CNA map step 3) asks for the page to name the repository, so no row was
  added and the record is disposed as not reported. Ask: Sattyam. Raised 2026-12-23 by sattyamjjain.
- **Should Red Hat's two Quarkus MCP records get a pin that reports the extension's presence?** Red
  Hat's CVE-2026-157949 and CVE-2026-157950 name the Red Hat build of Apicurio Registry 3 and a package
  in Red Hat's own browser, with no Maven coordinate and no version, and the quarkiverse project
  publishes no advisory for either. Its main branch still numbers transient connections from a static
  counter, so no release is known to be fixed. Both are disposed as not reported. A pin on
  `io.quarkiverse.mcp:quarkus-mcp-server-*` at any version would claim a range neither record gives.
  Ask: Sattyam. Raised 2026-12-26 by sattyamjjain.
- **Should the bundled feed read a repository advisory's range the way the CVE record does when they
  differ?** n8n's advisory for CVE-2026-130167 writes its npm ranges as `< 2.47.6`, `< 2.48.3` and
  `< 3.2.2`; the feed reads one range per release line, so the third starts at 3.0.0, and npm has no
  3.x release. CVE.org's record gives 2.49.0 below 3.2.2, so `n8n` 2.49.0 to 2.50.20 has no finding
  for it (CHANGELOG.cves.md, 2026-12-26). Ask: Sattyam. Raised 2026-12-26 by sattyamjjain.

## Where the code and a ruling disagree

- **Should a scanned repository's own config be able to switch on network use?** The 6 Dec 2026
  build ruling (R13) says network and output-location settings are command line or environment
  only, never repo-settable. In `agent_audit_kit/commands/_config_keys.py`, `verify-secrets` and
  `llm-scan` are still ordinary config keys, while `probe-tls`, `live` and `output` are command
  line only ([the ruling](decisions/2026-12-06-scanned-repo-cannot-choose-output-or-network.md)).
  Make the two command line only, or record why they stay? Ask: Sattyam.
  Raised 2026-12-07 by sattyamjjain.
- **Should the compliance report print PASS for a control nothing judged?** The ruling says a
  clean result is never called compliance, and a row the scanner cannot evidence says so instead
  of printing a tick. `output/compliance.py` prints PASS and counts "Controls met" for any
  control with no findings, even one with no mapped rule. Ask: Sattyam.
  Raised 2026-12-11 by sattyamjjain.

- **Should `aak check-file` ask Click whether `--severity` was given?** It compares the value with
  the default `low` (`commands/check_file.py`), so a config `severity` beats an explicit
  `--severity low`. The rule is that a flag given on the command line wins (0.7.0). Ask: the
  maintainer; no ruling needed. Raised 2026-12-07 by sattyamjjain.
- **Should the VS Code extension show an INCOMPLETE scan as incomplete?** Its scan half reads none of
  `summary.complete`, `scannerFailures` or `llmGaps`, so an unfinished scan looks like a partial
  clean result. The 6 Dec ruling says an editor never lets a finding hide. Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.
- **Should the mobile-mcp pin (CVE-2026-108391) read `--port`?** The 11 Dec order said it applies only
  when the server is launched with `--port`; the pin row reads the version alone. Ask: Sattyam.
  Raised 2026-12-11 by sattyamjjain.
- **Should CVE-2026-12957 (AWS language servers below 0.0.113) get a ledger row?** `CHANGELOG.cves.md`
  names it in prose with no row, and any id in the ledger hides the record from the watcher for good.
  Ask: Sattyam. Raised 2026-12-12 by sattyamjjain.
- **Which tag style is the rule?** `docs/RELEASING.md` shows a lightweight tag; every tag from v0.6.39
  on is annotated. Pick one and make the doc match. Ask: Sattyam. Raised 2026-12-12 by sattyamjjain.
- **Should `include-user-config` be settable from a scanned repo's config?** Today it is, so a repo can
  make a scan read the user's home configs; the 6 Dec list of command-line-only keys does not name
  it. Ask: Sattyam. Raised 2026-12-12 by sattyamjjain.

## Rules

- **Should AAK-TRUST-003 keep reporting bare `*` and `mcp__*` allows?** Claude Code's permissions
  page says such an unanchored allow glob is skipped and approves nothing. The scanner still
  matches them, on purpose, with the doc line quoted beside the pattern. Ask: Sattyam.
  Raised 2026-11-29 by sattyamjjain.
- **Does AAK-TRUST-006's premise still hold?** It reports project allows that "could shadow
  user-level deny rules", but Claude Code's permissions page says "If a tool is denied at any
  level, no other level can allow it." Ask: Sattyam.
  Raised 2026-12-02 by sattyamjjain.
- **Should AAK-TRUST-009's project-config arm drop from CRITICAL to HIGH?** Codex 0.129.0 and
  later ignore provider keys in project config; the lead recommended HIGH
  ([as ordered](decisions/2026-11-07-trust-009-project-arm-stays-critical.md)). Related: AAK-TRUST-002
  stays CRITICAL on the user settings file while AAK-TRUST-009's user-file finding is HIGH.
  Ask: Sattyam. Raised 2026-11-07 by sattyamjjain.
- **Should AAK-PERM-ASK-BYPASS-001 be held out of build gates?** Its README and CLAUDE.md arm
  reads instruction files that no slice has measured. It was left gating because it already
  failed builds as part of AAK-HOOK-FAILOPEN-001. Ask: Sattyam.
  Raised 2026-12-02 by sattyamjjain.
- **Should the eight MCP auth 2026 rules be held until measured?** They gate today and are not in
  `rules/gating.py` `HELD`; holding them would need a new hold reason. Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.
- **Do HIGH and CRITICAL scoped-instruction rules need a minimum sample before the 80% bar
  applies?** Each rests on 2 to 4 findings. Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.
- **Should AAK-HOOK-002 also flag the whole environment (`$(env)`) sent to a network command?**
  Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.
- **Should the context-mode pin split into MEDIUM below 1.0.0 and HIGH from 1.0.0?** It reports
  HIGH from 0.9.18 today. Ask: Sattyam. Raised 2026-12-10 by sattyamjjain.
- **Should scanners skip test and fixture paths?** Measured misses keep coming from test inputs,
  and no policy has been set either way. Secret and personal-data findings there report one level
  lower instead, which he approved on 25 Dec
  ([decision](decisions/2026-12-25-secrets-in-test-files-one-level-lower.md)); whether to skip, or
  to spread the lower level to other families, is still his call.
  Ask: Sattyam. Raised 2026-10-17 by sattyamjjain.
- **Which framework-specific rule families from the 7 Nov 2026 work list (item P2.4) are still
  wanted?** LiteLLM, Google ADK, LangChain, LangGraph, the OpenAI Agents SDK and others. The
  recommendation was to start with version-pinned bypasses and build only where a maintainer or
  release confirms the shape. Ask: Sattyam. Raised 2026-11-07 by sattyamjjain.

- **Which rule-id prefix does a CVE pin take for a product with no MCP server?** Some pins drop
  `MCP-` (Chatchat, AgentScope, Langflow A2A); the pin table's convention is `AAK-MCP-` (aiui was
  renamed on 2 Dec). Ask: Sattyam. Raised 2026-12-02 by sattyamjjain.
- **Should AAK-TRUST-002 stay CRITICAL on the user settings file while AAK-TRUST-009's user arm is
  HIGH?** Ask: Sattyam. Raised 2026-12-02 by sattyamjjain.
- **Should PERM-001 and the Rust taint arms be held until measured?** Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.
- **Should a broken feed module keep failing every scan with exit 2?** `engine._data_feeds` imports the
  feed modules outside the registry's guard; an optional scanner that fails to import is skipped
  instead. Ask: Sattyam. Raised 2026-10-28 by sattyamjjain.
- **File issues or precision PRs for the Glama-study misreads?** AAK-SECRET-004 held on 0 of 155
  non-test hits; OAUTH-001, IPI-WILD-CORPUS-001, the SHELL and ARGV-TOCTOU rules and DNS-REBIND-001
  also misread there. Ask: Sattyam. Raised 2026-12-11 by sattyamjjain.

## Pins, feeds and the ledger

- **Should `scanners/_versions.py` learn pre-release ordering?** It would fix folded pre-release
  pins (cc-connect), but it touches every pin. Ask: Sattyam.
  Raised 2026-11-30 by sattyamjjain.
- **Keep or drop the `open` and MCP Inspector rows in `data/cna_package_map.json`?** Only
  langflow of that batch is in the pin tables. Ask: Sattyam.
  Raised 2026-10-30 by sattyamjjain.
- **Should CVE ids that rules cite without a ledger row be backfilled into `CHANGELOG.cves.md`?**
  On 5 Dec 2026, 108 ids cited before 0.6.37 had no row; they were left alone. Ask: Sattyam.
  Raised 2026-12-05 by sattyamjjain.
- **Should AAK publish a daily signed feed bundle (owner item O4-4)?** No workflow for it exists.
  Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.

- **Record the sibling records that aged out of the watcher unfiled?** The TS SDK's CVE-2026-25536,
  CVE-2026-0621 and CVE-2025-66414, mcp-atlassian's CVE-2026-77271 and Heym's CVE-2026-67542 can now
  only be recorded by a batch. Ask: Sattyam. Raised 2026-12-08 by sattyamjjain.
- **Were the 131 feed advisories across 17 pinned packages with no pin row triaged before 0.7.0?**
  Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.
- **Revisit Google MCP Toolbox's older CVEs (14537 to 14541, 15829) after the npm launcher finding?**
  Ask: Sattyam. Raised 2026-12-08 by sattyamjjain.
- **Schedule the records left without a pin on 12 Dec?** Image rows for Homarr (below v2.5.0), Postiz
  (v2.20.0 to v2.26.4), Agenta (v0.119.0 to v0.133.3) and Nezha (below v2.8.0) wait on a fix read at
  the tag; fastCRW's package is unresolved; a reviewed `tumf/mcp-shell-server` map row is drafted.
  Ask: Sattyam. Raised 2026-12-12 by sattyamjjain.
- **Set the feed bundle's 400 MB cap on the malicious-release file from a measured bundle?** It is a
  guess today. Ask: Sattyam. Raised 2026-12-07 by sattyamjjain.

## Compliance

- **Which rules should evidence RBI MRM 2026 para 54** (scope of usage, action limits, access
  review)? It was left unmapped because a partial row would print PASS falsely. Ask: Sattyam.
  Raised 2026-12-11 by sattyamjjain.

## Defaults shipped in 0.7.0 that wait for his confirmation

- **Does Sattyam confirm the defaults put to him during the completeness build?** Each shipped
  as built and stands until he reverses it: `--redact-identity` uses a fixed salt; `aak discover`
  JSON names the host and user by default
  ([decision](decisions/2026-12-06-discover-names-host-and-user.md)); `--live --yes` starts
  servers anywhere with no container check; `aak integrate claude` writes no MCP server allowlist
  ([decision](decisions/2026-12-07-integrate-writes-no-mcp-allowlist.md)); only `aak scan` fetches
  an org policy and hooks keep their own `fail-on`
  ([decision](decisions/2026-12-07-only-scan-fetches-an-org-policy.md)); the six AAK-ORGPOLICY severities (DENIED HIGH,
  UNAPPROVED MEDIUM); and a repo may lower a severity without a policy. Ask: Sattyam.
  Raised 2026-12-07 by sattyamjjain.
- **What do the assistant hosts actually send and honour?** The config-gate hooks for Codex,
  Copilot, Cursor and Gemini rest on vendor pages, not captured payloads. Open: real payloads;
  whether Cursor reads `{}` as "no decision"; whether Codex honours `additionalContext` on
  PreToolUse; which folder Codex and Copilot start an MCP server in; and whether a console fast
  path is worth it for the 150 ms hook budget. Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.

## Precision and verdicts

- **Do the pre-registered decision rules for the blind verdict sheets stand, and when will the
  verdicts come?** About 581 rows. They gate published precision, the held instruction-file
  rules, the AAK-MCP-001 OAuth split and the INFO cap on scoped rule files. The settings-helpers
  sheet took AI-rated verdicts on his instruction of 20 Dec 2026. Ask: Sattyam.
  Raised 2026-12-06 by sattyamjjain.
- **Should the third-party scanner shootout be run, and where?** It installs and runs other
  vendors' scanners, so it needs a throwaway VM or container. The default is to publish results
  in this repo with no outside PR. Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.
- **Does the LLM canary's refusal repeat on its scheduled Monday run, and does the `--llm-scan`
  page need a note?** Its first run failed by design when the model refused a tool call as cyber
  content. Ask: Sattyam. Raised 2026-12-10 by sattyamjjain.

## Disclosure

- **Do the two pending private notices go out?** One from the October 2026 batch was judged
  worth sending; the other is a per-server note from the 11 Dec aggregate scan of a public
  directory (a default-open endpoint, not a confirmed hole). Details stay in the private session
  files. Ask: Sattyam. Raised 2026-10-10 by sattyamjjain.
- **Should the 64 AAK-SSRF-MAPPED-001 hits from the MCP Security Index be triaged for private
  notices?** The recommendation was yes. Ask: Sattyam. Raised 2026-11-07 by sattyamjjain.

## Releases

- **Add required reviewers to the `pypi` environment?** It has no protection rules (checked 12 Dec), so
  nothing waits before a PyPI publish. Ask: Sattyam. Raised 2026-11-12 by sattyamjjain.
- **Should the release's Trivy step gate on image CVEs?** It sets no exit code today. Ask: Sattyam.
  Raised 2026-10-21 by sattyamjjain.
- **Should `tests/test_repo_metadata_sync.py` write to a temp copy?** It runs `--write` on the real
  tree mid-suite, which hides a stale CITATION date. Ask: the maintainer.
  Raised 2026-11-11 by sattyamjjain.
- **Who runs a real `brew install` and `scoop install`, so `docs/install.md` can mark them available?**
  Scoop needs Windows. Ask: Sattyam. Raised 2026-12-10 by sattyamjjain.
- **Accept winget's classic `public_repo` token scope once winget-pkgs #502875 merges?** It can write
  to every public repo he owns. Ask: Sattyam. Raised 2026-12-10 by sattyamjjain.
- **Who runs a real signed `aak evidence create --sign` and a signed feed bundle?** Only fakes test
  the sigstore path today. Ask: Sattyam. Raised 2026-12-07 by sattyamjjain.

## CI and pages

- **Have the Aikido UI exclusions (`tests/fixtures/`, `examples/`, `site/`) been applied?**
  Ask: Sattyam. Raised 2026-11-14 by sattyamjjain.
- **Who looks at the open Scorecard CI-Tests and SAST alerts, and when?** Ask: Sattyam.
  Raised 2026-12-10 by sattyamjjain.
- **Should the fuzz-pr job's 30-minute cap allow for corpus-download retries?** GitHub artifact API
  failures can use it up. Ask: the maintainer. Raised 2026-12-11 by sattyamjjain.
- **Update the stale scorecard-action comments, and does Dependabot's 2.4.4 ignore still serve a
  purpose?** Ask: the maintainer. Raised 2026-12-12 by sattyamjjain.
- **Should `test_gen_coverage_script_runs_clean` fail on stale pages instead of rewriting them in
  place?** Ask: Sattyam. Raised 2026-12-11 by sattyamjjain.
- **Who refreshes `docs/comparisons.md`, stale since September, and when?** Ask: Sattyam.
  Raised 2026-12-11 by sattyamjjain.

## Distribution and people

- **Who becomes the second maintainer, and who is the GitHub account successor?** Scorecard's
  Code-Review check scores zero while one person approves every PR. Once someone joins they become a required
  reviewer on the `pypi` environment and get PyPI and GHCR access. Until he says otherwise the
  repo stays user-owned (GHCR packages do not move with a transfer) and the services
  conflict-of-interest clause stays out. Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.
- **Should every client's scoped rule files be listed by `aak discover`?** Antigravity's
  `.agents/rules/*.md` was left out. Ask: Sattyam. Raised 2026-12-07 by sattyamjjain.

## Integrations and hosts

- **Run the CI templates live (GitLab, Azure, Jenkins, Bitbucket, CircleCI, Tekton)?** Open with it:
  whether a Bitbucket repository access token is enough for Code Insights, and whether the GitLab in
  use accepts SAST schema 15.2.4. Ask: Sattyam. Raised 2026-12-06 by sattyamjjain.
- **Drop the fail-open Cursor `beforeShellExecution` hook from the Grok listing?** Ask: Sattyam, with
  the listing's reviewers. Raised 2026-12-10 by sattyamjjain.
- **Run an NVDA or VoiceOver pass over the packaged `.vsix` and the playground?** Ask: Sattyam.
  Raised 2026-12-10 by sattyamjjain.
- **Run the MDM scripts in a Jamf, Kandji or Intune tenant?** The macOS root path is untested and the
  osquery pack was checked only against SQLite stubs. Ask: Sattyam (needs his accounts).
  Raised 2026-12-07 by sattyamjjain.
- **Confirm LM Studio's version on Windows and Linux from a real install?** Only the last-launch
  record is read there. Ask: Sattyam. Raised 2026-12-11 by sattyamjjain.
- **When are the VS Code and Copilot Chat host-version readers scheduled?** Ask: Sattyam.
  Raised 2026-12-11 by sattyamjjain.
- **Should the context-mode rule report 2.0.0 to 2.2.4 for CVE-2026-150232?** The record says fixed in
  2.0.0, but its own second commit ships in 2.2.5, and 2.x checks no non-shell `ctx_execute` code
  before then. The rule keeps the record's 2.0.0 and says so. Ask: Sattyam. Raised 2026-12-16 by
  sattyamjjain.

## Watch items

- **Revisit the post-quantum urgency if a classical break is confirmed.** The rules assume none is.
  Ask: the maintainer, as a watch item. Raised 2026-12-05 by sattyamjjain.
- **Correct an outside newsletter's "424 of them" if it ran.** The right wording is "424 of the 458
  refusing endpoints". Ask: Sattyam. Raised 2026-12-11 by sattyamjjain.
