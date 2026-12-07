# The stale-feed warning

A scan checks the packages a project declares, locks, installs and launches against
two offline feeds: known-malicious releases (OSV's `MAL-` records) and published
advisories (OSV, plus NVD's CNA records). A scan never downloads them. It reads the
copy `aak update` cached in `AAK_HOME` (`~/.agent-audit-kit` by default), else the
copy bundled with the release you installed. Every report names the copy it read and
when that copy was generated:

```text
Malicious-release feed: bundled copy, generated 2026-12-04T05:14:43Z
Advisory feed: bundled copy, generated 2026-12-06T07:58:16Z, NVD CNA records modified 2026-08-08 to 2026-12-06
```

A release published yesterday is in no copy older than yesterday, so past
`--max-feed-age` days (3 by default) the scan calls a feed stale and says so.

## NOTE or WARNING

| Line | When | What to do |
|---|---|---|
| `NOTE:` | the copy bundled with the release, of a known age | nothing, if the release's data is enough for you; `aak update` for newer |
| `WARNING:` | a copy `aak update` cached and then let age, a copy of unknown age, or a feed that could not be read | `aak update` |

Each release refreshes its bundled copy within two days of its tag, so a NOTE tells
you how old the release's data is. A WARNING means a cache someone refreshed once has
fallen behind, or a feed is unreadable and nothing is checked against it. The level changes only the wording: `--max-feed-age` and
`--fail-on-stale-feed` treat both the same.

The line goes to the console report, or to stderr for JSON, SARIF, `-o` and
`--quiet`. The SARIF run carries it as a notification, and each report's `dataFeeds`
carries `ageDays` and `stale`.

## Refresh the feeds

```bash
aak update
```

This downloads OSV's exports (about 300 MB for all nine registries; `--ecosystems`
picks fewer) and NVD's recent CNA records, and writes both feeds into `AAK_HOME`. On a
failure it keeps what it had and exits non-zero. The GitHub Action runs
`update --nvd-days 0` before each scan unless you set `update-feeds: 'false'`.

## Fail the build on a stale feed

```bash
aak scan . --fail-on-stale-feed
```

The scan writes its report, then exits 2 when either feed is stale. Use it where a
scan against old data should not pass.

## Change the age, or turn the test off

`--max-feed-age 7` allows seven days. `--max-feed-age 0` turns the age test off; a
feed of unknown age is still stale. An [org policy](org-policy.md) can set a floor no
repository can loosen.

## A host with no network

Build a bundle where you have network and install it on the other host:

```bash
aak update --export aak-feeds.tar.gz     # on a host with network
aak update --import aak-feeds.tar.gz     # on the host without
```

[Run in air-gapped CI](air-gapped-ci.md) covers signing and checking the bundle,
baking it into an image, and the Action's `feed-bundle` input.
