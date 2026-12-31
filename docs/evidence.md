# Evidence bundles

An auditor asks for the same things every time: the scan results, what the
project ships, which rules ran, which feeds they read, and proof that none of
it changed after the run. AAK writes each of those already, from a different
command. `aak evidence create` runs one scan and files them all in one zip,
with a manifest of every file's SHA-256; `aak evidence verify` checks a bundle
against that manifest.

```bash
aak evidence create . -o evidence.zip
aak evidence verify evidence.zip
```

```text
Evidence bundle written to evidence.zip: 24 files, created 2026-12-07T09:12:44Z, SHA-256 8ab667...
Verified 24 file(s) against manifest.json: created 2026-12-07T09:12:44Z by AgentAuditKit 0.6.39, commit 4f2c...
```

Without `-o`, the bundle is `aak-evidence.zip` in the current directory, and a
link, a FIFO or anything else that is not a regular file under that name is
refused (exit 2), as `aak report` refuses one for its PDF. A path given with
`-o` is checked the same way inside the current directory, and written as given
anywhere else.

## What is inside

Each file comes from the command that writes it on its own, so a bundle never
holds a second version of a report.

| File | What it is | Written by |
|---|---|---|
| `auditor-index.md` | Start here: the bundle sorted by the five records auditors ask for (inventory, least privilege, human-approval gates, tool-call logs, change control), with the files and rules for each, what this scan found or could not assess, what no file can show and which run-time layer holds the rest. [For auditors](for/auditors.md) explains it | `aak evidence create` |
| `manifest.json` | Every other file's path, SHA-256 and size; the project's name and git commit; the scan's totals, suppressed and advisory-hidden counts and settings; the rule bundle's SHA-256; which copy of each offline feed the scan read and how old it was; whether the CBOM read everything; the pin comparison; the auditor index's counts per record (`auditorIndex`) ([`schema/evidence-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/evidence-v1.schema.json)) | `aak evidence create` |
| `scan.json` | The scan, json-v1, at every severity, suppressed findings listed apart | `aak scan --format json-v1` |
| `scan.sarif` | The same scan as SARIF 2.1.0, suppressed findings kept with `suppressions[]` unless the config's `sarif-suppressed` is `omit` | `aak scan --format sarif` |
| `scan.html` | The same scan as one offline page, saying which findings the project's `fail-on` (else the default) fails | `aak scan --format html` |
| `sbom.cdx.json` | CycloneDX 1.7 SBOM of the MCP server packages | `aak sbom` |
| `aibom.cdx.json` | CycloneDX 1.7 AI-BOM, carrying the rule bundle's SHA-256 | `aak sbom --format aibom` |
| `cbom.cdx.json` | CycloneDX 1.7 cryptographic BOM | `aak sbom --format cbom` |
| `openvex.json` | OpenVEX statements for the SBOM's packages | `aak vex` |
| `frameworks/<key>.txt` | Each framework's controls, PASS, FAIL or NOT ASSESSED (no rule mapped to the control had a file to read), and for CERT-In's guidelines the clauses no file can evidence, listed apart; `--framework` picks some, the default is all | `aak scan --compliance <key>` |
| `rules.json` | The rule bundle the scan ran | `aak export-rules` |
| `config/agent-audit-kit.yml` | The config the scan read, when there was one | |
| `config/custom-rules/` | Each [custom rule](custom-rules.md) file the config loaded | |
| `pins/tool-pins.json`, `pins/verify.json` | The tool pin file and what comparing it with the configs found, when the project has one | `aak verify` |
| `feeds/feed-bundle-manifest.json` | When the scan read a feed from the cache `aak update` writes: each cached feed file's SHA-256, size and build time, the manifest `aak update --export` would write | `aak update --export` |
| `README.txt` | What the bundle holds and how to check it | |
| `manifest.json.sigstore.json` | With `--sign` only: the Sigstore signature of `manifest.json` | |

## What the scan follows

The scan reads the project's `.agent-audit-kit.yml`, or the file `--config`
names, as `aak scan` does: its `rules`, `exclude-rules`, `ignore-paths`,
custom rules, waivers, baseline, `aak-ignore` comments and the advisory tier
(advisory findings are left out and counted unless `include-advisory: true`).
Every severity is written, INFO included, whatever `min-severity` says. The
org policy's `verify-secrets` and `llm-scan` are not run: the bundle is made
offline, and a note on stderr says so. Its OpenVEX document reads suppressed
findings too, as `aak vex` does, because a waiver accepts a risk and does not
make a package unaffected.

`create` exits 0 when it wrote the bundle, 1 when it wrote it but a scanner
did not read every file or the CBOM did not (the manifest's `scan.complete`
and `cbom` say which), and 2 when it wrote nothing: a config it cannot read, a
refused output, a malformed `SOURCE_DATE_EPOCH`, or a failed signature. It is
not a gate: findings alone never change the exit code. Use `aak scan` for that.

## The same tree gives the same bytes

The members are sorted by name, each stamped with the bundle's `createdAt`,
mode 0644, compressed the same way; the SBOM and AI-BOM take their serial
number from their content; the scan's duration is written as 0. `createdAt` is
`SOURCE_DATE_EPOCH` when it is set, else the current time, so:

```bash
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) aak evidence create . -o evidence.zip
```

run twice on the same commit writes the same bytes. What can still differ
between two runs: the feeds' `ageDays`, measured when the scan runs (to a tenth
of a day); the git `dirty` flag; the grammars the `taint` extra installed
(`analysis`); a feed `aak update` refreshed in between; and the AAK release.

## What it records about you

No absolute path and no host or user name: the manifest names the project
directory, not its path, and records the options of the run, not its command
line. `--include-host` adds the host name, user name and OS. The project's own
config, pin file and custom rule files are copied only when they resolve inside
the project, so a link in a scanned repository cannot put a file from elsewhere
on your machine into a bundle you hand on.

## Sign it

`--sign` signs `manifest.json` with Sigstore, keyless, and puts the signature
in the archive as `manifest.json.sigstore.json`. Every other file is covered by
its digest in the manifest. It needs the `verify` extra
(`pip install "agent-audit-kit[verify]"`) and an OIDC identity: the job's own in
CI, found as sigstore finds it (GitHub Actions with `id-token: write`, GitLab CI
with an `id_tokens` entry named `SIGSTORE_ID_TOKEN` and `aud: sigstore`,
Buildkite, CircleCI, GCP), else a browser sign-in, which starts only when stdin
and stdout are both a terminal. With neither, `create` exits 2 before the scan,
with one line saying what the CI job needs; it never opens a browser or waits
for one. It is the one step that connects anywhere: Sigstore's Fulcio, Rekor and
TUF services, as [data handling](trust/data-handling.md) lists. Rekor publishes
the signer's identity; no file of the bundle is sent.

A reader checks who signed it:

```bash
aak evidence verify evidence.zip --signature \
  --signer-identity https://github.com/OWNER/REPO/.github/workflows/evidence.yml@refs/heads/main \
  --signer-issuer https://token.actions.githubusercontent.com
```

`--offline` uses the trust root that ships with sigstore instead of refreshing
it. `verify` exits 0 when every file and the signature match, 1 when one does
not (each problem is listed), and 2 when the file is not an evidence bundle or
the signature cannot be checked.

## Attest it in GitHub Actions

`--predicate FILE` writes an in-toto predicate for
[`actions/attest`](https://github.com/actions/attest): the manifest's project,
scan totals and rule bundle digest, plus the manifest's own SHA-256
([`schema/evidence-predicate-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/evidence-predicate-v1.schema.json)).
The bundle is the attestation's subject, so a policy can read the totals
without opening it.

```yaml
name: Evidence

on:
  release:
    types: [published]

permissions:
  contents: read

jobs:
  evidence:
    runs-on: ubuntu-latest
    permissions:
      contents: write       # attach the bundle to the release
      id-token: write       # sign the attestation
      attestations: write   # store the attestation
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: pip install agent-audit-kit==0.7.19
      - run: |
          SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
            aak evidence create . -o evidence.zip --predicate predicate.json
      - uses: actions/attest@v4
        with:
          subject-path: evidence.zip
          predicate-type: https://sattyamjjain.github.io/agent-audit-kit/attestations/scan-result/v1
          predicate-path: predicate.json
      - run: gh release upload "$TAG" evidence.zip
        env:
          GH_TOKEN: ${{ github.token }}
          TAG: ${{ github.event.release.tag_name }}
```

Pin each action by commit in your own workflow. Anyone can then check the
bundle with the [GitHub CLI](https://cli.github.com/) and AAK:

```bash
gh attestation verify evidence.zip -R OWNER/REPO \
  --predicate-type https://sattyamjjain.github.io/agent-audit-kit/attestations/scan-result/v1
aak evidence verify evidence.zip
```

The predicate type is an identifier, not a page.

## Keeping bundles

Keep one bundle per release, or per audit period, for as long as the framework
you report against asks you to keep records, somewhere it cannot be edited: a
release asset, or an object store with a retention lock. A bundle says what AAK
found in that tree on that day, with that rule bundle and those feeds; it is not
a statement that the project is secure, and an older bundle does not cover
rules or advisories published after it.
