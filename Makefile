# AgentAuditKit task runner.
#
# The State of MCP report is a build artifact: `make report` regenerates
# results.json from the local benchmarks/data crawl (gitignored) and the
# committed registry manifest, deterministically and offline, so the numbers in
# research/state-of-mcp-2026/REPORT.md cannot drift from the code. `make corpus`
# is the report's one network step (refreshes the manifest from the MCP
# Registry); it is intentionally separate from `report`.

RESEARCH := research/state-of-mcp-2026
CORPUS   := benchmarks/data
MANIFEST := $(RESEARCH)/corpus/registry-manifest.json
RESULTS  := $(RESEARCH)/results.json

.PHONY: report corpus report-check report-pdf report-pdf-check report-figures-check count-check crosswalk crosswalk-check test lint typecheck repo-description \
        cli-reference cli-reference-check reference reference-check trust-pages trust-pages-check runs-nothing-page runs-nothing-page-check reviewed-dates-check surfaces surfaces-check editor-surfaces editor-surfaces-check plugin-files plugin-files-check osquery-pack osquery-pack-check \
        cve-latency cve-latency-check cve-latency-queue-check cve-latency-refresh \
        remediation-corpus remediation-corpus-check osv-ignores osv-ignores-check \
        fp fp-check \
        fp-instruction fp-instruction-check fp-instruction-pin fp-instruction-pin-scoped fp-instruction-fetch \
        mcptox mcptox-check mcptox-fetch \
        large-repo-bench large-repo-bench-check \
        bundled-feeds bundled-feeds-check \
        registry-parity cve-deferral-check
.PHONY: neutral-shootout neutral-shootout-check neutral-shootout-fetch
.PHONY: neutral-msb neutral-msb-check neutral-msb-fetch
.PHONY: accuracy-page accuracy-page-check neutral-fudan-cve-check neutral-real-configs-check neutral-real-configs-fetch

## report: regenerate results.json from the corpus + manifest (offline, deterministic)
## Also re-renders the human PDF, because the docs site serves it at a stable URL
## and a PDF left behind by a results.json bump is a published wrong number.
report:
	python $(RESEARCH)/run_report.py \
	  --corpus $(CORPUS) \
	  --registry-manifest $(MANIFEST) \
	  --out $(RESULTS)
	python scripts/render_report_pdf.py

## report-pdf: re-render just the human PDF from the committed results.json
report-pdf:
	python scripts/render_report_pdf.py

## report-pdf-check: fail if the PDF was built from a different results.json.
## Not a byte-diff: reportlab stamps a /CreationDate, so two renders of the same
## input differ. The stamp beside the PDF records its source hash instead.
report-pdf-check:
	@python scripts/render_report_pdf.py --check

## corpus: refresh the MCP Registry corpus manifest (the one network step). The walk
## runs until the registry returns no cursor: every page, no cap.
corpus:
	python $(RESEARCH)/fetch_registry.py

## report-figures-check: fail if a governed report figure is stated outside a
## `report:` marker. report-check guards results.json against the corpus; this
## guards the published prose against results.json, which is the gap that let
## `100% (421/421)` sit in the README while the data said 424 -- unmarked, so the
## marker test could not see it.
report-figures-check:
	@PYTHONPATH=. python scripts/check_report_figures.py

## report-check: fail if results.json is not byte-identical to a fresh run (drift guard)
report-check:
	@python $(RESEARCH)/run_report.py --corpus $(CORPUS) --registry-manifest $(MANIFEST) --out /tmp/aak-report-check.json >/dev/null
	@diff -q $(RESULTS) /tmp/aak-report-check.json >/dev/null && echo "report is up to date" \
	  || (echo "results.json is stale — run 'make report' and commit" && exit 1)

## fp: re-measure the benign-slice false-positive benchmark and refresh every artifact
## it feeds (slice manifest, results.json, README badge). Offline, deterministic, ~5s.
## The adjudication in adjudication.json is a HUMAN judgement and is never regenerated —
## re-running this after a rule change requires re-adjudicating the findings by hand.
fp:
	python benchmarks/false_positive/corpus.py --write
	python benchmarks/false_positive/run.py --write
	python scripts/sync_fp_badge.py

## fp-check: fail if any false-positive artifact is stale vs a fresh derivation (drift guard).
## This is the guard that was missing: the corpus manifest grew 1,374 -> 1,641 servers, the
## benign slice 368 -> 536, and the published rate went on describing a slice that no longer
## existed because nothing checked. The last line checks the hand-written RESULTS.md: its
## Limitations kept the 2026-08-24 run's numbers under a headline reporting 2026-09-03's.
fp-check:
	@python benchmarks/false_positive/corpus.py --check
	@python benchmarks/false_positive/run.py --out /tmp/aak-fp-check.json >/dev/null
	@diff -q benchmarks/false_positive/results.json /tmp/aak-fp-check.json >/dev/null && echo "fp results are up to date" \
	  || (echo "results.json is stale - run 'make fp', re-adjudicate by hand, and commit" && exit 1)
	@python scripts/sync_fp_badge.py --check
	@python scripts/check_fp_results_page.py
	@$(MAKE) --no-print-directory fp-instruction-check

## fp-instruction: re-derive the instruction-file slice (slice.json) and re-scan it
## (results.json) from the committed manifest and the local cache, then the scoped rule,
## command and agent files (results-scoped.json, sample-scoped.json and the page's
## "Scoped run" subsection). Offline once `fp-instruction-fetch` has filled the cache.
## Like `fp`, it never touches adjudication.json or adjudication-scoped.json: a run that
## moves the findings needs a fresh adjudication (`run.py --init-adjudication`, which
## refuses to overwrite a set verdict; a moved scoped sample is adjudicated again).
fp-instruction:
	python benchmarks/false_positive/instruction_files/corpus.py --write
	python benchmarks/false_positive/instruction_files/run.py --write
	python benchmarks/false_positive/instruction_files/run.py --scoped --write

## fp-instruction-check: the instruction slice's drift guard. Both manifests validate and
## match the scanners' instruction paths and scoped rows, slice.json matches a fresh
## derivation, the scans match results.json and results-scoped.json (only when the cache
## is filled; otherwise each says NOT CHECKED, which is a skip and not a pass), and
## RESULTS.md states no rate while an adjudication is pending, then exactly the
## adjudicated one.
fp-instruction-check:
	@python benchmarks/false_positive/instruction_files/corpus.py --check
	@python benchmarks/false_positive/instruction_files/run.py --check
	@python benchmarks/false_positive/instruction_files/run.py --scoped --check
	@python scripts/check_fp_instruction_page.py

## fp-instruction-pin: (network, one-time) re-pin the instruction-file corpus from the
## SENTINEL bench manifests: repository metadata and head commits through `gh api graphql`,
## every instruction file by SHA-256. A re-pin is a corpus refresh and moves the slice.
fp-instruction-pin:
	python benchmarks/false_positive/instruction_files/fetch.py pin

## fp-instruction-pin-scoped: (network, read-only `gh api`) pin the scoped rule, command and
## agent files of the slice's repositories at the commits manifest.json pins: git tree
## listings and blobs only, every file by SHA-256 in manifest-scoped.json, the bytes in the
## cache. A re-pin moves the scoped sample, so it is never part of `make fp-instruction`.
fp-instruction-pin-scoped:
	python benchmarks/false_positive/instruction_files/fetch.py pin-scoped

## fp-instruction-fetch: (network) fill the cache from manifest.json, verifying every SHA-256.
## Third-party file contents live only there, never in a commit: the cache is a user cache
## directory outside the repo ($XDG_CACHE_HOME/agent-audit-kit/fp-instruction-files, or
## AAK_FP_INSTRUCTION_CACHE), so no scan of the repo reads it.
fp-instruction-fetch:
	python benchmarks/false_positive/instruction_files/fetch.py fetch

## mcptox: re-measure AAK's rules-only recall on MCPTox (benchmarks/mcptox/results.json).
## Offline once the cache is filled, deterministic, about a minute. MCPTox is a public labelled
## set and rule authors have seen it since the first run, so `run.py --write` refuses to replace
## a measurement with a run of a changed package unless `--supersede untuned|tuned` says which
## that run is; a run after rule changes made with sight of MCPTox is post-tuning (`tuned`).
mcptox:
	python benchmarks/mcptox/run.py --write

## mcptox-check: RESULTS.md states only results.json's rates (offline, always runs), and a
## fresh run of the measured package reproduces results.json. Without the cache it says NOT
## CHECKED, and once agent_audit_kit/ has changed it says NOT COMPARED, because the published
## recall belongs to the frozen rule set. Neither is a pass.
mcptox-check:
	@python scripts/check_mcptox_results_page.py
	@python benchmarks/mcptox/run.py --check

## neutral-fudan-cve-check: the Fudan CVE corpus (W4 part c) waits for its server list, so there
## is no run to compare; its RESULTS.md and results.json must agree on status, date and the CVE
## table, and the pre-registered analysis plan must still hash to what results.json recorded.
neutral-fudan-cve-check:
	@PYTHONPATH=. python benchmarks/neutral/fudan_cve/check.py

## neutral-real-configs-check: the real-config precision sample (W4 part d), AI-rated;
## results.json, RESULTS.md's sample and result blocks, sample.json and verdicts.json must agree,
## and the pre-registered decision rule must still hash to what results.json recorded. Re-deriving
## sample.json and the clustering needs the private manifest and the cache; without them it says
## NOT CHECKED.
neutral-real-configs-check:
	@PYTHONPATH=. python benchmarks/neutral/real_configs/run.py check

## neutral-real-configs-fetch: (network) refill the cache from the private manifest in the user
## cache, verifying every SHA-256. Third-party files live only there, never in a commit.
neutral-real-configs-fetch:
	PYTHONPATH=. python benchmarks/neutral/real_configs/run.py fetch

## accuracy-page: write docs/explanation/accuracy.md, the one table of every published accuracy
## figure, from the results files (the FP benchmark, MCPTox and every benchmarks/neutral/*/results.json).
accuracy-page:
	PYTHONPATH=. python scripts/gen_accuracy_page.py

## accuracy-page-check: fail if the page is not what the results files give, or a neutral
## results.json breaks the summary-row schema in scripts/gen_accuracy_page.py.
accuracy-page-check:
	@PYTHONPATH=. python scripts/gen_accuracy_page.py --check

## large-repo-bench: time `aak scan` over the synthetic 200-package monorepo of
## benchmarks/large_repo/generate.py (offline; three runs with the [taint] grammars and three
## without, plus one traced run each for peak memory; about 15 minutes) and rewrite
## results.json and RESULTS.md. Run it on a quiet machine: the page records the load.
large-repo-bench:
	PYTHONPATH=. python benchmarks/large_repo/run.py --write

## large-repo-bench-check: RESULTS.md states only results.json's figures, and results.json
## measured the corpus the generator writes (offline, no scan).
large-repo-bench-check:
	@PYTHONPATH=. python benchmarks/large_repo/run.py --check

## mcptox-fetch: (network, once) download the pinned MCPTox release file and verify its size,
## SHA-256 and git blob id. MCPTox has no license, so the file lives only in a user cache
## outside the repo ($XDG_CACHE_HOME/agent-audit-kit/mcptox, or AAK_MCPTOX_CACHE).
mcptox-fetch:
	python benchmarks/mcptox/fetch.py

## neutral-shootout-fetch: (network, once) clone mcp-scanner-shootout at the commit AAK's flag
## rules name into a user cache outside the repo ($XDG_CACHE_HOME/agent-audit-kit/shootout, or
## AAK_SHOOTOUT_CACHE), with no hook, filter or submodule, and verify it against
## benchmarks/neutral/shootout/manifest.json. Refuses on any mismatch. Nothing in the tree is run.
neutral-shootout-fetch:
	python -I benchmarks/neutral/shootout/fetch.py

## neutral-shootout: the pre-registered run of benchmarks/neutral/shootout/RESULTS.md: AAK 0.7.0
## (AAK070, the `aak` of a 0.7.0 wheel in its own virtual environment), both frozen corpora, 3 runs
## each, network off (NEUTRAL_NETWORK_OFF), an empty HOME per scan. SHOOTOUT_RAW is a new directory
## outside the repo for the raw logs. run.py refuses if the network is up, the pre-registration
## changed, the cache or AAK is not the pinned one, or a result is already recorded.
NEUTRAL_NETWORK_OFF ?= $(if $(filter Darwin,$(shell uname -s 2>/dev/null)),sandbox-exec -p '(version 1)(allow default)(deny network*)',unshare --map-root-user --net)
neutral-shootout:
	$(NEUTRAL_NETWORK_OFF) python -I benchmarks/neutral/shootout/run.py --run \
	  --aak "$(AAK070)" --raw-out "$(SHOOTOUT_RAW)" --network-off "$(NEUTRAL_NETWORK_OFF)"

## neutral-shootout-check: offline, no corpus needed. The pre-registered part of RESULTS.md still
## hashes to preregistration.lock, results.json agrees with itself (every Wilson interval
## recomputed), and RESULTS.md's Results section is the block results.json renders.
neutral-shootout-check:
	@python -I benchmarks/neutral/shootout/run.py --check

## neutral-msb: the one run of AAK's rules (no model) on MaliciousSkillBench's held-out split
## (benchmarks/neutral/msb). Offline once the cache is filled, a few minutes; reading the
## Parquet file needs pyarrow, a benchmark-only dependency. It refuses unless the
## pre-registration lock holds, the measured code is committed and no results.json exists:
## a re-measure is a new, separately recorded run. Run it with the network denied.
neutral-msb:
	python benchmarks/neutral/msb/run.py --write

## neutral-msb-check: the pre-registration is still the locked text, results.json is
## consistent, and RESULTS.md's Results section is what it renders (offline, always runs);
## then a fresh run compared with results.json. Without the cache or pyarrow that part says
## NOT CHECKED, and once agent_audit_kit/ has changed it says NOT COMPARED. Neither is a pass.
neutral-msb-check:
	@python benchmarks/neutral/msb/run.py --check

## neutral-msb-fetch: (network, once) download the files manifest.json pins from the Hugging
## Face dataset at its pinned revision and verify each SHA-256. The skill texts keep their
## upstream terms and live only in a user cache outside the repo
## ($XDG_CACHE_HOME/agent-audit-kit/msb, or AAK_MSB_CACHE).
neutral-msb-fetch:
	python benchmarks/neutral/msb/fetch.py

## count-check: fail if ANY rendered count is stale. Two guards, because they cover
## different halves and each one alone gives a false all-clear:
##   check_counts.py     - unmarked prose ("N rules across M categories") in tracked *.md
##   sync_rule_count.py  - generated surfaces: the shields badge + alt text, action.yml,
##                         __init__.py, docs/rules.md, and every <!-- rule-count --> anchor
## The badge sat outside check_counts.py's phrase list, so `make count-check` reported
## clean with a stale badge until v0.3.88. Both now run under the one target.
## Last, the live github.com description against the rendered one (gh repo view; fails
## on a mismatch, skipped with a message when gh is missing or not authenticated).
count-check:
	@PYTHONPATH=. python scripts/check_counts.py
	@PYTHONPATH=. python scripts/sync_rule_count.py --check
	@PYTHONPATH=. python scripts/render_repo_metadata.py --check-live sattyamjjain/agent-audit-kit

## crosswalk: regenerate docs/crosswalk/nsa-csi-owasp-agentic.md from the rule registry
## and the compliance mappings (offline, deterministic). crosswalk-check fails when the
## committed page differs from what the generator writes; the counts job runs it, and
## tests/test_crosswalk.py asserts the same equality, because the page rotted unseen
## until #1060 (row 7).
crosswalk:
	@PYTHONPATH=. python scripts/sync_crosswalk.py

crosswalk-check:
	@PYTHONPATH=. python scripts/sync_crosswalk.py --check

## osv-ignores: mark every test-fixture manifest directory as intentionally vulnerable for
## OSV-Scanner and Scorecard (one osv-scanner.toml per directory); osv-ignores-check reports drift
osv-ignores:
	@python scripts/sync_osv_ignores.py

osv-ignores-check:
	@python scripts/sync_osv_ignores.py --check

## cli-reference: regenerate the parts of docs/cli.md written from the Click commands
## (the command table with each command's network use, every option of every command
## but `scan`, and the `--compliance` values; offline, deterministic). cli-reference-check
## fails when the page differs; the counts job runs it and tests/test_cli_reference.py
## asserts the same, because the hand-typed table listed 18 of 27 commands.
cli-reference:
	@PYTHONPATH=. python scripts/gen_cli_reference.py

cli-reference-check:
	@PYTHONPATH=. python scripts/gen_cli_reference.py --check

## reference: regenerate the key tables of docs/reference/configuration.md from
## agent_audit_kit/commands/_config_keys.py and the tables of docs/reference/environment.md
## from agent_audit_kit/envvars.py (offline, deterministic). reference-check fails when a
## page differs; the counts job runs it and tests/test_gen_reference.py asserts the same.
reference:
	@PYTHONPATH=. python scripts/gen_reference.py

reference-check:
	@PYTHONPATH=. python scripts/gen_reference.py --check

## trust-pages: regenerate the network table on docs/trust/data-handling.md from
## scripts/network_surfaces.py, the one list of AAK's network uses (the CLI
## reference's Network column reads it too; offline, deterministic). trust-pages-check
## fails when the page differs; the counts job runs it and tests/test_trust_pages.py
## asserts the same, and also fails on a module that connects without a row.
trust-pages:
	@PYTHONPATH=. python scripts/gen_trust_pages.py

trust-pages-check:
	@PYTHONPATH=. python scripts/gen_trust_pages.py --check

## runs-nothing-page: regenerate the tables on docs/trust/what-runs.md from scripts/runs_nothing.py
## (the command lines tests/test_runs_nothing.py runs over a hostile repository, what it plants,
## the one git command line they may start, and what each command starts by design) and from
## scripts/network_surfaces.py (when each command connects; offline, deterministic).
## runs-nothing-page-check fails when the page differs; the counts job runs it and
## tests/test_runs_nothing.py asserts the same.
runs-nothing-page:
	@PYTHONPATH=. python scripts/gen_runs_nothing_page.py

runs-nothing-page-check:
	@PYTHONPATH=. python scripts/gen_runs_nothing_page.py --check

## surfaces: regenerate docs/coverage/clients.md from the per-client surface table
## (agent_audit_kit/surfaces.py; offline, deterministic). surfaces-check fails when the
## page differs; the counts job runs it and tests/test_surfaces.py asserts the same.
surfaces:
	@PYTHONPATH=. python scripts/gen_surfaces_page.py

surfaces-check:
	@PYTHONPATH=. python scripts/gen_surfaces_page.py --check

## editor-surfaces: regenerate the file lists the editor extensions hand the language server
## (vscode-extension/src/surfaces.generated.ts, with fastpath.PARTIAL_RULES beside the globs,
## editors/zed/languages.generated.txt and the `languages` line of editors/zed/extension.toml)
## from agent_audit_kit/filekinds.py and fastpath.py (offline, deterministic). editor-surfaces-check fails when any differs; tests/test_editor_surfaces.py
## asserts the same.
editor-surfaces:
	@PYTHONPATH=. python scripts/gen_editor_surfaces.py

editor-surfaces-check:
	@PYTHONPATH=. python scripts/gen_editor_surfaces.py --check

## plugin-files: regenerate the agent plugin's rendered files under integrations/plugin/ (the MCP,
## LSP and Gemini entries and the four hook files) from integrations/mcp-registry/server.json,
## agent_audit_kit/ide/selectors.py and agent_audit_kit/integrate/hosts.py (offline,
## deterministic). plugin-files-check fails when any differs; tests/test_plugin_tree.py asserts the same.
plugin-files:
	@PYTHONPATH=. python scripts/gen_plugin_files.py

plugin-files-check:
	@PYTHONPATH=. python scripts/gen_plugin_files.py --check

## osquery-pack: regenerate deploy/osquery/aak-agent-configs.conf from the per-client surface
## table (agent_audit_kit/surfaces.py; offline, deterministic). osquery-pack-check fails when
## it differs; tests/test_osquery_pack.py asserts the same.
osquery-pack:
	@PYTHONPATH=. python scripts/gen_osquery_pack.py

osquery-pack-check:
	@PYTHONPATH=. python scripts/gen_osquery_pack.py --check

## reviewed-dates-check: fail when a page whose claims go stale with time (the comparison
## page) was last reviewed longer ago than its limit in scripts/check_reviewed_dates.py.
## A calendar check, so it runs on link-check.yml's weekly cron, never on a PR or a tag.
reviewed-dates-check:
	@python scripts/check_reviewed_dates.py --check

## cve-latency: regenerate docs/cve-latency.md from the ledger. Not offline: the
## open-queue row reads the live cve-response tracker via gh (read=no without
## it); run the script with --issues-json FILE to render a fixed queue.
cve-latency:
	python scripts/cve_latency.py

## cve-latency-check: fail if docs/cve-latency.md is stale vs the ledger (drift guard,
## offline: pytest runs it every time and release.yml on every tag)
cve-latency-check:
	@python scripts/cve_latency.py --check

## cve-latency-queue-check: fail if the published open-queue row disagrees with
## the tracker (network). Deliberately NOT part of cve-latency-check: that one
## runs in pytest and on every tag, and a published number must not gate a
## release. Runs on the daily CVE cron beside the ageing gate.
cve-latency-queue-check:
	@python scripts/cve_latency.py --check-queue

## cve-latency-refresh: top up docs/data/cve-published.json from NVD (network)
cve-latency-refresh:
	python scripts/cve_latency.py --refresh

## remediation-corpus: regenerate remediation-key-corpus.json from benchmarks/data (offline, deterministic)
remediation-corpus:
	python scripts/gen_remediation_key_corpus.py

## remediation-corpus-check: fail if remediation-key-corpus.json is stale vs benchmarks/data.
## tests/test_remediation_keys_are_real.py runs the same comparison but skips without the
## gitignored benchmarks/data crawl, so CI never does: run this locally when a rule change can move it.
remediation-corpus-check:
	@python scripts/gen_remediation_key_corpus.py --check

## bundled-feeds: (network, the release cut's step) refresh the feeds the wheel ships:
## CISA's KEV catalog first (one GET, about 2 MB), which the advisory refresh reads to keep
## every KEV-listed record; the malicious-release feed from GitHub's malware advisories
## since it was last checked; then the advisory feed from OSV's exports and NVD's last 120
## days, kept to the agent lane and the KEV-listed records (about 300 MB plus the NVD read;
## set NVD_API_KEY to shorten it), and with GITHUB_TOKEN the reviewed repositories' own
## advisories, plus NVD's record of each one's CVE whose range start the feed would guess.
## Commit the three data files in the release PR. Never run
## by a test or a CI job: tests read frozen copies and the benchmarks a committed snapshot
## (benchmarks/feed_snapshot).
bundled-feeds:
	python scripts/refresh_bundled_kev.py
	python scripts/refresh_bundled_malicious.py --since-checked
	python scripts/refresh_bundled_advisories.py

## bundled-feeds-check: (offline) fail when a bundled feed or the KEV catalog is more than
## 2 days older than HEAD's commit, the check release.yml's bundled-feeds job runs on the
## tagged commit before anything publishes. Passes on the release PR head right after bundled-feeds.
bundled-feeds-check:
	@python scripts/check_bundled_feeds.py --release-time "$$(git log -1 --format=%cI)" --max-lag-days 2

## registry-parity: does the version we declare actually exist on PyPI? (network)
## The only check here that looks OUTSIDE the repo. Every other version guard
## compares one in-repo surface to another, and all of them passed on 2026-08-31
## while 0.3.91 was declared and PyPI served 0.3.90. Also runs daily in CI --
## the failure is time-based, so a push-only gate cannot see it.
registry-parity:
	@python scripts/check_registry_parity.py

## cve-deferral-check: every `cve-deferred` issue must name a target date (network, needs gh)
## `cve-deferred` is the one label that switches the release gate off, and until
## 2026-09-04 its only obligation was a prose comment nothing read -- so a deferral
## and a silent drop were the same gesture. Runs inside the release gate; this target
## is for checking the queue before you get there.
cve-deferral-check:
	@python scripts/check_cve_deferrals.py

## test: run the test suite
test:
	python -m pytest -q

## lint: ruff
lint:
	ruff check .

## typecheck: mypy the package
typecheck:
	mypy agent_audit_kit

## repo-description: print the GitHub "About" description, rendered from RULE_COUNT.
## Paste the output into repo Settings > About when RULE_COUNT changes — GitHub's
## description field is not writable from a CI token (see docs/RELEASING.md).
repo-description:
	@PYTHONPATH=. python scripts/render_repo_metadata.py
