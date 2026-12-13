---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: MASTER-PLAN R24, 6 Dec 2026; slots assigned 7 Dec (`badge-json` 18, `feed-bundle` 19, `extra-reports` 20, org policy 21 to 23)
---
The Action's inputs reach `entrypoint.sh` as positional arguments in fixed slots. A new input takes the
next slot, in `action.yml`'s `args`, in `entrypoint.sh` and in `tests/test_action_inputs.py` `SLOTS`.
A removed input leaves `''` in its slot, and `entrypoint.sh` ignores it, so no later slot moves. When
`upload-sarif` goes, slot 5 stays.

Why: a Docker action has no named arguments. Moving a slot silently feeds every later input the wrong
value in every user's workflow.
