---
date: 2026-11-07
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work list of 7 Nov 2026, item P0.1
---
The axios entry names the exact compromised releases, 1.14.1 and 0.30.4, plus plain-crypto-js. `data/vuln_db.json` stays readable by every released parser: entries keep `affected` (`">=1.14.1 <=1.14.1"`) and add an optional exact `versions` list that new code reads first. A test runs a frozen copy of 0.6.30's parser over the file, and the code table `KNOWN_VULNERABLE_PACKAGES` must equal the file.

Why: `aak update` on every installed release downloads main's copy of this file. The old entry was a slice of another CVE (CVE-2024-39338) under the wrong label, and Sattyam had promised the fix publicly on 31 Oct.
