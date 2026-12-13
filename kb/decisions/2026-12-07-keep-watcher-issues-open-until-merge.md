---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE batch for #1348 to #1352, 7 Dec 2026
---
Issues the watcher filed stay open until the PR that disposes them merges. They are closed after
merge, each with its disposition comment.

Why: open issues count toward the watcher's 10-issue cap. With five open it can file at most five
more and then stops; closing them early lets it file five every six hours, which refills the queue
before the tag.
