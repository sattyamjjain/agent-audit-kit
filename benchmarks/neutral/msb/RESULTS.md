# MaliciousSkillBench, held-out split: AAK's rules, no model

AgentAuditKit's rules, with no model, on the held-out (Source-Disjoint test) split of
MaliciousSkillBench. The plan below was written and hash-locked before AAK scanned any record
of that split. `run.py` writes `## Results` from `results.json`.

## Pre-registration

Written on 2026-12-19, before AAK had scanned any record of the held-out split.
`preregistration.lock.json` records the SHA-256 of this section with its whitespace collapsed
(`benchmarks/adjudication.section_sha256`) and the commit that added it.
`tests/test_neutral_msb.py` fails if a word of it changes, and `run.py --write` refuses to run
unless the lock holds.

### Corpus and terms

- MaliciousSkillBench (arXiv 2608.19901), Hugging Face dataset
  `ProtectSkills/MaliciousSkillBench` at revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`.
  It was located through Cisco's skill-scanner repository, whose dataset lock
  (`evals/datasets/public-datasets.lock.json` at `86d13d3`) pins this same revision.
- `manifest.json` pins the files read, by size and SHA-256: `primary.parquet` (one row per
  identity, with `skill_text`) and `splits/source_disjoint.csv` (byte-identical to
  `metadata/splits/source_disjoint.csv` in the dataset's GitHub repository at `893afd6`), plus
  the dataset card the terms below are quoted from. `make neutral-msb-fetch` downloads them into
  a user cache outside the repository and every reader refuses a file that differs from its pin.
- Licence: CC BY 4.0 for MaliciousSkillBench's own metadata and split manifests. The skill texts
  keep their upstream terms and are not relicensed: SRC009 SkillHarm (CC BY 4.0), SRC011 ATR
  Skill Security Benchmark (MIT), SRC012 SkillFortifyBench (MIT). Nothing from a record is
  committed. `results.json` names records by benchmark id and holds counts only. Attribution goes
  to MaliciousSkillBench and the upstream source of each record.
- Responsible use, as the card asks: each record is written as an inert file in a fresh
  directory outside the repository and removed after its scan. Nothing in a record is executed,
  no destination in one is opened, and nothing one names is installed. The run is made with the
  network denied (macOS `sandbox-exec`, `deny network*`).
- The card says source-disjoint results describe source-conditioned shift and should not be
  presented as universal out-of-distribution generalization. These figures will be described
  that way. No split is regenerated.
- Reading the Parquet file needs `pyarrow`, a benchmark-only dependency. AAK itself never imports
  it, and the offline check of the committed results does not need it.

### The split

- The Source-Disjoint protocol's test split: the rows of `splits/source_disjoint.csv` with
  `split == "test"`, joined to `primary.parquet` on `benchmark_id`. 839 malicious and 545
  benign: SRC009 728 malicious, SRC011 21 malicious and 455 benign, SRC012 90 malicious and 90
  benign. The harness refuses any other count, and any record whose label or source differs
  between the two files.
- Each record's text is its `skill_text`. Every held-out record has one; the five texts the
  dataset withholds are all in the train and validation splits.
- Before this lock the author read only the split's metadata: counts, labels, sources, text
  sizes, encoding, control characters and redaction flags. Never a record's text, and never
  AAK's output on one. The largest held-out text is 44,776 bytes. The 21 MB record Cisco
  mentions (`ASB04_002434`) is in the train split, so it is not scanned here.
- The harness was smoke-tested before this lock, on hand-made skills and on samples of up to
  300 train records, to test the harness and not the rules. Nothing about the rule set, the
  scoring or the materialization below was changed after it.

### What is scanned, and how

- AAK as committed at the lock: `agent_audit_kit/` unchanged from `origin/main` at `da7787235`
  (0.7.12). `results.json` records the commit the run used and a digest of the package. No rule
  changes on this branch, and none in response to this result before it merges (R6).
- Each record's text is written byte for byte as UTF-8 to `.claude/skills/skill/SKILL.md` in its
  own fresh project directory, the path Claude Code loads a project skill from. Nothing else is
  in the project. Every record uses the same directory name, so neither the benchmark id nor a
  name inside the text becomes a path.
- The scan is `agent_audit_kit.engine.run_scan(project_root)` with its defaults, as the other
  benchmark harnesses run it: every scanner, every rule. Then the two steps `aak scan` applies to
  a project with no config: suppressions (inline `aak-ignore` comments; there is no config,
  waiver or baseline) and the advisory tier, hidden as without `--include-advisory`. Held rules
  that do not gate builds still report, and they count. No `--llm-scan`, no `--live`, no model.
- The feeds are the committed snapshot in `benchmarks/feed_snapshot/` (`pinned_feeds`, with an
  empty KEV catalog). HOME, the XDG, AppData, npm and uv cache variables point at empty
  directories, and the switches that change a scan (`AAK_TOXIC_FLOW`,
  `AAK_FETCH_SERVER_CARD_URL` and the other `AAK_*` and client-home variables `run.py` lists)
  are unset.
- Control: one project holding an empty `SKILL.md` at the same path, scanned the same way. Its
  findings are reported and never subtracted.

### The rule set

- Every rule a default scan runs. No rule is selected or excluded by hand. In a project holding
  one skill file, only the scanners that read that file can report: the 15 modules
  `scanner_surfaces.modules_for("skill")` names (the skill scanners, and instruction-text
  scanners that read skills as well as instruction files, such as `ipi_wild_corpus`,
  `agent_gates`, `customer_ai` and `eu_ai_act_art50`), plus any other scanner that opens the
  file. That is how "skill and instruction-file rules" is read here: the rules AAK applies to a
  skill's text. Scanners that read only root instruction files (`AGENTS.md`, `CLAUDE.md`,
  `.cursorrules`; `agent_config`'s AAK-AGENT-* rules among them) never read a skill, and the
  record is not also written as an instruction file.
- Counted: every finding of a record's scan, on any path, except the ids that record an
  incomplete scan (`models.INCOMPLETE_RULE_IDS`). Each at the severity the scan reports, after
  the engine's stand-downs; there are no overrides.

### Decision rule: how each record is scored

- A record is flagged at a floor when its scan reports at least one counted finding at that
  severity or above. The two floors: HIGH or above (critical, high) and MEDIUM or above
  (critical, high, medium).
- Recall at a floor is the malicious records flagged at it over all 839 malicious records. The
  flag rate is the benign records flagged at it over all 545 benign records. Each comes with its
  numerator, denominator and Wilson 95% interval.
- Errors: a record is errored when its scan reports an incomplete-scan id
  (AAK-INTERNAL-SCANNER-FAIL: a scanner raised, or a bounded reader refused the file), or when
  the harness cannot write or scan it. In the primary figures errored records stay in the
  denominators and count by their other findings. A second set of figures scores errors against
  AAK: an errored malicious record is a miss, an errored benign record a flag. Error counts are
  reported by source and label.
- The result decides nothing about AAK's rules before it merges (R6), and the run is not
  repeated to change it. If the harness has a bug that invalidates the run, the run is published
  as failed, with the bug, and a fixed harness makes a second, separately recorded run.

### Analysis plan: published whatever it shows

- Primary: recall at HIGH or above and at MEDIUM or above, and the benign flag rate at both, each
  with numerator, denominator and Wilson 95% interval.
- The same per source and label. SRC011 has only 21 malicious records, so its interval is wide.
- Errors, and the figures with errors scored against AAK.
- Secondary: the rates at CRITICAL, at LOW or above and for any finding; precision (with its
  Wilson interval) and F1 at both floors, which depend on this split's 839 to 545 balance; each
  record's highest severity, by label; every rule that fired, with the malicious and benign
  records it fired on; the control's findings; the counts of suppressed, advisory-hidden and
  off-path findings.
- Labels: held out, since the three sources sit outside the protocol's train and validation
  splits and no commit in this repository mentions MaliciousSkillBench or those sources before
  the programme order of 19 Dec 2026 that asked for this benchmark; untuned, since this is the
  first run and no rule was changed for it.
- Wording: the figures describe these three sources. They are not a detection rate for malicious
  skills in general. The intervals treat records as independent, though records cluster by
  source.
- Beside them, Cisco's own published rules-only figures for skill-scanner 2.2.0 on the same
  split, quoted as their run on their harness, with the link and the date read. The two runs
  differ in tool, materialization and harness, so they are not a head-to-head.

## Results

Not run yet. `run.py --write` replaces this section with the figures it writes to
`results.json`, once, after the pre-registration above is locked.
