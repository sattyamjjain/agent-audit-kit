---
date: 2026-12-12
decided_by: Claude (KEV lane and main session), departing from the literal rule of Sattyam's order A
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 12 Dec 2026, order A item 2; PR #1426
---
The registry-repo step maps a package kept in a monorepo folder when exactly one accepted package's name and folder's last segment both equal the record's product (case-folded), no accepted package sits at the repository root, and no search hit was left unread. Other accepted folder packages do not block it, and any other shape stays a review case.

Why: npm's `create-vite` is accepted for vitejs/vite beside `vite`, so the order's literal rule mapped nothing and CVE-2026-140097 stayed unmapped. misskey-dev/misskey to `misskey-js` must still print for review.
