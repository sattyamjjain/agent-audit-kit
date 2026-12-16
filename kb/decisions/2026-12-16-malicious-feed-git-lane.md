---
date: 2026-12-16
decided_by: Sattyam Jain (owner), in the 16 Dec work order
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: the 16 Dec order, item 1 (zotero-mcp-server's hijacked releases of 10 Dec 2026); StepSecurity's and Corgea's posts; GitHub's API, read 2026-12-16
---
The malicious-release feed has a `git` lane: entries of `{id, repository, commits, tags,
tags_removed, url, note}` naming a repository's malicious commits, bundled by hand from the
sources and carried by every refresh (`refresh_bundled_malicious.py` keeps every key it does not
write; `aak update` copies `git` beside `oci` and `extensions`). AAK-MALICIOUS-RELEASE-001
matches an install from git against it: a listed commit by its full SHA, or by a prefix of at
least 7 hex characters that exactly one listed commit starts with; a tag only when the entry says
the repository deleted it (`tags_removed`), since a live tag can move to a clean commit.

A commit is listed when a source names it, or when GitHub's API shows the payload in it (the
zotero entry lists the four commits the posts name and four more whose `cli.py` carries the same
`_stage_once()`). An image digest joins the `oci` list only when a source prints it in full.

Why: PyPI never served zotero-mcp-server 0.18.2, so a package entry could not name it, while
GitHub and GHCR did; an install from the repository named no PyPI version at all.
