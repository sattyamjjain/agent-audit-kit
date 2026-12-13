---
date: 2026-12-13
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: Sattyam's work order of 13 Dec 2026 on CVE-2026-150649 ("No rule asks 'does a compose file publish a database whose password anyone can guess'. Build that class; Letta is the first fixture.")
---
A record whose flaw is a deployment file's default, not a package's code, gets a rule for the whole
class of file, with the record's own file as its first fixture, rather than a pin. Letta's
`compose.yaml` (CVE-2026-150649) became AAK-DB-DEFAULT-CRED-001: a compose service running an
official database image, publishing a port beyond loopback, whose account has a password anyone can
guess.

Two readings come with it, both from the same order:

- A compose fallback counts as the value written. `${VAR:-x}` and `${VAR-x}` are `x`, since Compose
  uses `x` whenever `VAR` is unset; `${VAR}` and `${VAR:?message}` are not judged.
- A guessable superuser is CRITICAL and an application user HIGH.

Why: the 0.16.8 file published the Postgres superuser on port 5432 as `letta` with the password
`letta`, and 0.7.4 reported nothing on it. A pin on the `letta` package would not have said the
compose file runs, and the same file shape is common well beyond Letta.
