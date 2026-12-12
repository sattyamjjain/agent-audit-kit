# Feeds on a host with no network

A scan checks the releases a project installs and launches against two offline
feeds: known-malicious releases, and published advisories. It never downloads
them. `aak update` refreshes them over the network, into `AAK_HOME`
(`~/.agent-audit-kit/` by default), and a scan reads those copies first, else the
copies bundled with the release. A scan calls either feed stale once it is more
than 3 days old (`--max-feed-age` changes that), because malware published after
the feed was built is not in it.

A host with no network cannot run `aak update`. It can install a **feed bundle**:
one archive holding the feeds, made on a host that has a network and moved across
however files move there.

## Where a bundle comes from

| Source | Freshness | Who it shows made it |
|---|---|---|
| A release's `aak-feeds-X.Y.Z.tar.gz`, from 0.7.0 on | Refreshed when the release was tagged | Signed by the release workflow at that tag (`.sigstore.json` beside it) |
| `aak update --export` on your own connected host | As fresh as the moment you run it | Yours: sign it with `--sign`, or hand the SHA-256 over separately |

A release bundle is stale 3 days after its tag. A site that scans every day
exports its own, on a schedule, from a connected host.

## Make a bundle

```bash
aak update --export aak-feeds.tar.gz
```

This runs the whole update first (the same downloads and flags as `aak update`,
`--nvd-days` and `--ecosystems` included), then packs the feeds into
`aak-feeds.tar.gz` and writes `aak-feeds.tar.gz.sha256` beside it. If the update
fails, nothing is exported: a bundle never carries feeds older than you asked
for. `--no-refresh` packs the feeds already in `AAK_HOME` and opens no
connection. The bundle carries `kev.json`, the copy of CISA's Known Exploited
Vulnerabilities catalog that makes a finding on a listed flaw CRITICAL, beside the
advisory feed; a release before 0.7.4 refuses a bundle that holds it, so import it
with the same release that exported it, or a later one.

`--sign` also signs the bundle with Sigstore, keyless, into
`aak-feeds.tar.gz.sigstore.json`. It needs `pip install "agent-audit-kit[verify]"`
and an OIDC identity: the CI job's own when it has one (on GitHub Actions,
`permissions: id-token: write`), else a sign-in in your browser, which starts only
when stdin and stdout are both a terminal. A job with neither exits 2 before the
update downloads anything, with one line saying what it needs, and never waits
on a browser. Signing talks to Sigstore's public services and records your
identity in its public log. Without `--sign`, nothing is signed and no such
connection is made.

The archive is deterministic: exporting the same feeds twice gives the same bytes.
Its first member, `MANIFEST.json`
([`schema/feed-bundle-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/feed-bundle-v1.schema.json)),
lists each feed file's SHA-256, size, generation time and entry count.

## Install a bundle

Copy the bundle and the files beside it to the host, then:

```bash
pip install "agent-audit-kit[verify]"   # to check a signature; not needed for --sha256
aak update --import aak-feeds-X.Y.Z.tar.gz \
  --signature aak-feeds-X.Y.Z.tar.gz.sigstore.json --release-tag vX.Y.Z
```

`--import` opens no connection. A signature is checked against the trust root
that ships with sigstore, so keep `agent-audit-kit[verify]` current on the host:
that trust root ages, and an old one cannot check a new release's signature.

For a bundle your organisation signed, name the signer instead of the release:

```bash
aak update --import aak-feeds.tar.gz --signature aak-feeds.tar.gz.sigstore.json \
  --signer-identity https://github.com/your-org/feeds/.github/workflows/export.yml@refs/heads/main \
  --signer-issuer https://token.actions.githubusercontent.com
```

Without the `verify` extra, check the digest instead: `--sha256 HEX`, with the
digest from a source you trust, or the `.sha256` file beside the bundle, which
`--import` reads when `--sha256` is not given. A `.sha256` file that travelled
with the bundle shows only that the file was not damaged on the way, and the
output says so. `--require-signature` refuses any import without `--signature`.

Before anything is installed, `--import`:

1. checks the bundle's SHA-256, its signature, or both;
2. reads the archive itself, and refuses a link, a device, a directory, a FIFO or
   an extended header, a name with a path in it, a name that is not one of the
   feed files or given twice, a member over its size cap, and an archive over
   500 MB;
3. checks each file's size and SHA-256 against the manifest, and that each parses
   as the feed it names;
4. refuses a feed generated before the copy it would replace, so an old bundle
   cannot roll the feeds back (`--allow-older` installs it anyway).

Only then does it move each file over its cached copy. A refused import changes
nothing: the feeds already there stay as they were. It prints each feed's age, and
a scan afterwards reports the feeds as `cached`, with their ages.

`--to DIR` installs somewhere other than `AAK_HOME`.

## Bake the feeds into a CI image

`AAK_HOME` moves every file AAK keeps per user: the feed caches, the
`aak watch-cve` state, the `aak notify` config, and the proxy's PID file and
logs. Install the bundle into the image and point `AAK_HOME` at it:

```dockerfile
COPY aak-feeds-X.Y.Z.tar.gz aak-feeds-X.Y.Z.tar.gz.sha256 /tmp/
RUN aak update --import /tmp/aak-feeds-X.Y.Z.tar.gz --to /opt/aak
ENV AAK_HOME=/opt/aak
```

## The GitHub Action

The Action's `feed-bundle` input takes a path in the workspace. When it is set,
the Action runs `agent-audit-kit update --import <path>` before the scan instead
of `update-feeds`, and downloads nothing. The Action's image has no sigstore, so
check the signature in a step before it:

```yaml
- name: Check the feed bundle's signature
  run: |
    pip install "agent-audit-kit[verify]"
    agent-audit-kit verify-bundle feeds/aak-feeds-X.Y.Z.tar.gz \
      --signature feeds/aak-feeds-X.Y.Z.tar.gz.sigstore.json --tag vX.Y.Z --offline
- uses: sattyamjjain/agent-audit-kit@vX.Y.Z
  with:
    feed-bundle: feeds/aak-feeds-X.Y.Z.tar.gz
```

The `.sha256` file has to be beside the bundle. A refused import is a warning, and
the scan runs with the feeds already in the image, naming any stale one.
