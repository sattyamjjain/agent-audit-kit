# Trust

What a security or procurement review of AgentAuditKit needs, in one place.

AgentAuditKit runs on your machine or CI runner as one process. A default
`aak scan` reads files and makes no network connection; every network use is a
flag, a command or an environment variable you set, except the GitHub
Action's `update-feeds` input, which is on by default and downloads the
offline feeds before the scan. There is no account, no telemetry and no server
side. The code is Apache-2.0.

## Pages

- [Data handling](data-handling.md): what a scan reads, what each command
  writes, how secrets are kept out of reports, and every network use with its
  endpoint, what is sent and which credential is read.
- [Privacy on the documentation site](privacy.md): what this site loads, and who
  sees a request.
- [What a scan runs](what-runs.md): the one program a command may start on
  a tree it did not choose (git, with that tree's programs turned off), what
  each command starts and connects to by design, and the hostile-repository
  test that holds this on every CI leg.
- [Architecture and data flow](architecture.md): the parts, the steps of a
  scan in order, the exit-code order, and where the feeds live.
- [Threat model](threat-model.md): attacks on AgentAuditKit itself, the code
  that answers each, what is left, and how to check a release.
- [Support](support.md): where to ask, what to include, what to expect, which
  versions are supported.
- [Versioning, deprecation and rule ids](versioning.md): what a patch and a
  minor release may change, which outputs are contracts, how a surface is
  retired, and what a rule id promises.
- [OSPS Baseline self-assessment](osps-baseline.md): each Level 1 control of
  the OpenSSF baseline, with status and evidence.
- [Maintainers and succession](succession.md): who holds which rights, what
  keeps working if the maintainer stops, and the plan for a second maintainer.

## Project files

- [SECURITY.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/SECURITY.md):
  how to report a vulnerability privately, and the triage targets.
- [GOVERNANCE.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/GOVERNANCE.md):
  who decides, who can release, how to become a maintainer.
- [MAINTAINERS.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/MAINTAINERS.md):
  the current maintainers, the path to maintainer, and what release rights
  involve.
- [SUPPORT.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/SUPPORT.md)
  and [CODE_OF_CONDUCT.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CODE_OF_CONDUCT.md).
- [CHANGELOG.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.md):
  every release, with a migration note when one asks something of users.

## Release artifacts and how to verify them

Each GitHub release carries `rules.json` (the rule bundle), its SHA-256, a
CycloneDX and an SPDX SBOM of the package, the standalone binaries for six
platforms with their checksums file, and a Sigstore bundle for the rule bundle,
each SBOM and the checksums file. The package is on PyPI as `agent-audit-kit`,
published from the release workflow through Trusted Publishing; the container
image is `ghcr.io/sattyamjjain/agent-audit-kit`. The wheel, the sdist, the image
and each binary archive carry SLSA build provenance signed by
`.github/workflows/build-and-attest.yml`, the reusable workflow the release
calls (SLSA v1 Build L3), and the image a CycloneDX SBOM attestation.

```bash
pip install "agent-audit-kit[verify]"
aak verify-bundle rules.json --signature rules.json.sigstore.json --tag vX.Y.Z
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

[Verify a release](../verify.md) covers every artifact, and releases built
before `build-and-attest.yml`.

The README carries the OpenSSF Scorecard badge for the repository.
