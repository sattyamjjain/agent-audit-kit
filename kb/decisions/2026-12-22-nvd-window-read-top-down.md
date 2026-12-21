---
date: 2026-12-22
decided_by: Claude (implementing session), under the 22 Dec order's leave to improve its sketch
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 22 Dec 2026 (team lead) to fix the NVD crawl; the PR fix(feeds): keep NVD records that change while aak update reads them
---
`nvd_feed.iter_pages` reads a query's first page, then the rest from the top index down, and the first
page again once `totalResults` has moved. `fetch` then reads the records NVD changed from the window's
end to that moment, again while such a read spans more than one page (at most `TOP_UPS`), and the
feed's NVD window ends where the last read ended. A record read twice is kept once, from its newest
copy. Never page NVD's `lastModified` window upward by `startIndex`, and never answer a drop in
`totalResults` by stepping `startIndex` back.

Why: NVD's API sorts by `published` whatever the query asks, and a record it changes leaves a
`lastModified` window, moving every later record down one index. NVD's change history for 21 Dec 2026,
18:17 to 18:35Z, shows 258 changes to 253 records, about four between two pages, most of them to
records published that month. Paged upward, each of that day's two refreshes of the bundled feed
missed a record of its lane: CVE-2026-150240 skipped, CVE-2026-156181 changed before its page. The
order sketched stepping back by any drop. A drop does not say where the record left from, so every
drop has to be read as one below the page; at four drops a page, almost every page is stepped back
and read again, and so is the read that steps back. Read from the top down, a record that leaves
moves only records already read, so no drop costs a page; only the first page is read again.
