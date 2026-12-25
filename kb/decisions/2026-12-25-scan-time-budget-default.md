---
date: 2026-12-25
decided_by: Claude (session lead), on Sattyam's delegation in session on 25 Dec 2026
recorded_by: sattyamjjain
area: scanners
status: accepted
source: session chat of 25 Dec 2026, asked "keep or change the 1,000,000-node budget and the 1,800-second limit", answered "you do it, keep doing things"; PR 2 of the performance pair (feat/scan-time-budget)
---
Keep `aak scan`'s default time budget at 1,800 seconds (`DEFAULT_MAX_SCAN_TIME`).

Why: 1,800 s is about 1.8 times the slowest scan measured with one parse per scan: 1,006 s, on the largest
project of the adoption set and under load. Its median there was 191 s. The runs behind both numbers are in
[2026-12-25-scan-time-budget-per-scan.md](2026-12-25-scan-time-budget-per-scan.md).

At the limit the scan reports INCOMPLETE and names the budget. Each scanner the budget stopped or kept from
starting is one INFO AAK-INTERNAL-SCANNER-FAIL, filed against `<scanner>`, with evidence that starts
`error=TimeBudget` and says the scan's time budget of 1800 s (`--max-scan-time`) was spent. A stopped
scanner reports none of its findings. The scan exits 1 unless the caller passes `--allow-scanner-failure`.
`--max-scan-time 0`, or `max-scan-time: 0` in the config, removes the budget, and any other whole number of
seconds replaces it.
