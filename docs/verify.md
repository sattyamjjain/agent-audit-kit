# Verify a release

Each `vX.Y.Z` tag publishes the package to PyPI, the container image to
`ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z` (the version without its `v`), and a
GitHub Release with the standalone binaries, the rule bundle, the package SBOMs,
the feed bundle and the CI templates. This page gives the command that checks
each one, and says what a passing check means.

## What is claimed

- **SLSA v1 Build L3 for the wheel, the sdist, the image, the CI templates
  archive and each standalone binary archive.** They are built on GitHub-hosted
  runners by
  `.github/workflows/build-and-attest.yml`, a reusable workflow that
  `release.yml` calls on the tag. That workflow signs a SLSA build provenance
  attestation for each file and for the image, and a CycloneDX SBOM
  attestation for the image. The signer is the reusable workflow, not the
  release workflow that holds the publishing environment, which is
  [GitHub's route to Build L3](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating).
  Pass `--signer-workflow` when you verify; without it, an attestation made by
  any workflow in the repository is accepted.
- **PEP 740 attestations on PyPI** for the wheel and the sdist, made by
  `release.yml` when it publishes them through PyPI's Trusted Publishing.
- **Sigstore signatures, no SLSA level,** for the rule bundle (`rules.json`), the
  package SBOMs (`sbom.cdx.json`, `sbom.spdx.json`), the binaries' checksums file
  (`agent-audit-kit_X.Y.Z_checksums.txt`) and the feed bundle
  (`aak-feeds-X.Y.Z.tar.gz`). `release.yml` signs them with keyless signing.
- **No Apple or Microsoft code signature** on the binaries' executables yet:
  [Install](install.md#standalone-binaries) says what that means on each OS.

This holds from the first release built by `build-and-attest.yml` (the CHANGELOG
entry that adds it names the version). [Older releases](#older-releases) differ.

## Before you start

The `gh attestation verify` commands need the [GitHub CLI](https://cli.github.com/)
signed in (`gh auth login`): they fetch the attestations through the GitHub API.
Set the version once:

```bash
V=X.Y.Z
```

## The wheel and the sdist

Download the wheel and check that `build-and-attest.yml` built it, on a
GitHub-hosted runner, from the release tag:

```bash
pip download "agent-audit-kit==$V" --no-deps --dest aak-dl
gh attestation verify "aak-dl/agent_audit_kit-$V-py3-none-any.whl" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" \
  --deny-self-hosted-runners
```

For the sdist, download `agent_audit_kit-$V.tar.gz` from the release's
[PyPI files page](https://pypi.org/project/agent-audit-kit/#files) and run the
same command on it.

Then check PyPI's own attestation, which says this repository published the file
through Trusted Publishing. The `pypi-attestations` CLI is not a stable
interface, its authors say, so install the version these commands were written
for:

```bash
pip install "pypi-attestations==0.0.32"
pypi-attestations verify pypi --repository https://github.com/sattyamjjain/agent-audit-kit \
  "pypi:agent_audit_kit-$V-py3-none-any.whl"
```

It prints `OK:` and the file name, and fails if another repository published it.
Name `pypi:agent_audit_kit-$V.tar.gz` for the sdist.

## The container image

The build provenance, then the SBOM attestation:

```bash
gh attestation verify "oci://ghcr.io/sattyamjjain/agent-audit-kit:$V" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" \
  --deny-self-hosted-runners

gh attestation verify "oci://ghcr.io/sattyamjjain/agent-audit-kit:$V" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" \
  --deny-self-hosted-runners \
  --predicate-type https://cyclonedx.org/bom
```

`gh` reads the image's manifest from ghcr.io with your Docker credentials. If it
reports an authentication error, run `docker login ghcr.io` first.

The attestation is about a digest, not a tag. To run exactly what you verified,
print the digest and pull by it:

```bash
digest="$(gh attestation verify "oci://ghcr.io/sattyamjjain/agent-audit-kit:$V" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" --deny-self-hosted-runners \
  --format json --jq '.[0].verificationResult.statement.subject[0].digest.sha256')"
docker pull "ghcr.io/sattyamjjain/agent-audit-kit@sha256:$digest"
```

The image is built for `linux/amd64` and `linux/arm64`; both attestations name the
multi-platform index. The SBOM describes the `linux/amd64` image, the platform of
the runner that wrote it. To read it, add
`--format json --jq '.[0].verificationResult.statement.predicate'` to the second
command.

A release also moves `latest` to its image, but the nightly rebuild then moves
`latest` and `nightly` to images with no attestation. Pin a version.

## The rule bundle and the package SBOMs

`verify-bundle` checks a file's Sigstore signature and that `release.yml` signed
it at the tag you name. It needs the `verify` extra:

```bash
pip install "agent-audit-kit[verify]"
gh release download "v$V" --repo sattyamjjain/agent-audit-kit \
  --pattern 'rules.json*' --pattern 'sbom.*'
agent-audit-kit verify-bundle rules.json --signature rules.json.sigstore.json --tag "v$V"
agent-audit-kit verify-bundle sbom.cdx.json --signature sbom.cdx.json.sigstore.json --tag "v$V"
agent-audit-kit verify-bundle sbom.spdx.json --signature sbom.spdx.json.sigstore.json --tag "v$V"
```

A changed byte, a signature from another repository or another tag each exit 2.
`--offline` uses the trust root bundled with `sigstore` instead of refreshing it.

## The feed bundle

```bash
gh release download "v$V" --repo sattyamjjain/agent-audit-kit --pattern 'aak-feeds-*'
agent-audit-kit verify-bundle "aak-feeds-$V.tar.gz" \
  --signature "aak-feeds-$V.tar.gz.sigstore.json" --tag "v$V"
```

`aak update --import` checks the same signature before it installs anything:
[Feeds on a host with no network](how-to/air-gapped-ci.md).

## The standalone binaries

Each archive was built, smoke-tested and attested on its own runner. Download
yours and check that `build-and-attest.yml` built it from the release tag:

```bash
A=agent-audit-kit_${V}_linux_amd64.tar.gz
gh release download "v$V" --repo sattyamjjain/agent-audit-kit --pattern "$A"
gh attestation verify "$A" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" \
  --deny-self-hosted-runners
```

For another platform, end `A` with `linux_arm64.tar.gz`, `darwin_arm64.tar.gz`,
`darwin_amd64.tar.gz`, `windows_amd64.zip` or `windows_arm64.zip` in place of
`linux_amd64.tar.gz`.

The checksums file lists all six archives' SHA-256, and `release.yml` signs it,
so a tool that reads checksums (aqua, Scoop) checks the bytes the build
attested. Check its signature, then your archive against it:

```bash
S=agent-audit-kit_${V}_checksums.txt
gh release download "v$V" --repo sattyamjjain/agent-audit-kit --pattern "$S*"
agent-audit-kit verify-bundle "$S" --signature "$S.sigstore.json" --tag "v$V"
sha256sum --check --ignore-missing "$S"
```

On macOS, `shasum -a 256 --check --ignore-missing "$S"` does the last step.
`verify-bundle` here is the one `pip install "agent-audit-kit[verify]"` gives,
not the binary you are checking.

## The CI templates

`ci-templates-X.Y.Z.tar.gz` holds the templates under `ci/` with the image pinned
to the release's digest and the CircleCI install checked against the wheel's
SHA-256. `build-and-attest.yml` attests it like the wheel:

```bash
gh release download "v$V" --repo sattyamjjain/agent-audit-kit --pattern 'ci-templates-*'
gh attestation verify "ci-templates-$V.tar.gz" \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref "refs/tags/v$V" --deny-self-hosted-runners
```

The digest it names is the one the image section above prints.

## What the release checks itself

After the GitHub Release exists, the release's Verify the published release job
runs the checks on this page against what was published: both image
attestations, with the tag resolving to the digest the build pushed; the wheel's
and sdist's provenance, and that PyPI serves the attested bytes; PyPI's PEP 740
attestations; the image's documented `docker run`; the package SBOM's component
count; `verify-bundle`, once accepting and twice refusing; and the binaries:
the signed checksums file, each archive's provenance, and a scan by the Linux
x86_64 binary. It runs after publishing, so it holds nothing back: a failure
turns the release run red. Before that, each binary's own runner unpacked its
archive and ran it with no Python on PATH and, on Linux and macOS, no network.
[Releasing](RELEASING.md) lists every release job.

## Older releases

Releases built before `build-and-attest.yml`:

- The image's provenance was signed by `release.yml` itself (SLSA Build L2).
  Verify it with
  `--signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/release.yml`
  in place of the reusable workflow, and no `--predicate-type`: there is no SBOM
  attestation.
- The wheel and the sdist carry only PyPI's PEP 740 attestations.
- There are no standalone binaries; they start with the release whose
  CHANGELOG entry adds them.
- Through v0.6.9, `verify-bundle --signature` could not verify a signature; use
  the Sigstore CLI as [Why it works this way](why.md#supply-chain) shows.
