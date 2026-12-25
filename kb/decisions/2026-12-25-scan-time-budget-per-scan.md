---
date: 2026-12-25
decided_by: Claude (performance lane), on the lead's adoption order of 25 Dec 2026
recorded_by: sattyamjjain
area: scanners
status: accepted
source: adoption order of 25 Dec 2026, performance pair, PR 2 (feat/scan-time-budget); measurements in the session folder adoption-1225/fixes/perf-parse-budget
---
`aak scan` has one time budget for the whole scan, not one per file or per scanner. A budget per file would
need every reader to time its own file and still leaves the scan unbounded: the largest project of the
adoption set has about 2,700 Python files. A budget per scanner multiplies by 156 scanners, and no single
number fits both a scanner that reads one config and one that walks every source. What a user asks is how
long the scan will take, and one number answers that.

The budget counts from the first scanner's start, so loading the scanners is not charged to it, and it
covers the custom rules, which run after the scanners. `--live`, `--llm-scan`, `--probe-tls` and
`--sessions` run after `run_scan` returns and are not counted; each has its own timeouts.

When it is spent, no scanner starts, and the running one stops at its next read through
`_helpers.read_bytes_capped`, which raises `ScanTimeSpent`. That is the one point nearly every scanner
passes through, and it needs no signal, which only the main thread can take and Windows lacks. `ScanTimeSpent`
is a `BaseException`, as `KeyboardInterrupt` is, so no scanner's `except OSError` or `except Exception`
reads it as one bad file and goes on to report as if it had finished. A stopped scanner reports none of its
findings: they are its return value, which it never reaches. A scanner that reads with `Path.read_text`, or
spends its time between reads, runs on until its next bounded read; the budget is a bound on starting work,
not a hard kill.

Each scanner stopped or not started is one INFO AAK-INTERNAL-SCANNER-FAIL finding with `TimeBudget`
evidence, filed against `<scanner>`. No new rule id: the condition is the one that rule already records, a
scanner that did not evaluate its rules everywhere, and the rule already survives `--rules` and severity
filters (`models.INCOMPLETE_RULE_IDS`), turns the scan INCOMPLETE (exit 1 unless `--allow-scanner-failure`)
and is named by every report. A budget therefore never drops a finding in silence.

The default is 1,800 seconds. The largest project of the adoption set (about 2,700 Python files) took 214 s
on 0.7.16 at a load average of 6 to 13. With the one-parse change its median was 191 s at a load of 4 to 16,
and its slowest of six runs 1,006 s, at a load of 27 to 55 with the laptop's swap nearly full. Without that
change its slowest run took 1,719 s at a load of 80 to 88, close to the default, so a laptop that loaded
scanning a project that large on main's code can meet it. CI runners are three to four times slower than an
idle laptop, which puts that project at 640 to 920 s on CI before the one-parse change, and less after it.
0 turns the budget off. `run_scan` has no budget unless a caller passes one, so `aak score` and every other
caller are unchanged.

The config key `max-scan-time` may sit in the scanned repository's own `.agent-audit-kit.yml`. That
repository can already narrow its scan (`ignore-paths`, `exclude-rules`), and a budget it sets low makes the
scan INCOMPLETE, which fails the build unless the caller passes `--allow-scanner-failure`, a flag no config
can set and an org policy can forbid.
