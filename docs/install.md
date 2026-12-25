# Install

AgentAuditKit is one program, `aak` (also installed as `agent-audit-kit`). Pick
the install that fits the machine.

## With Python 3.9 or later

```bash
uvx agent-audit-kit scan .            # run once, nothing installed
pipx install agent-audit-kit          # its own environment
pip install agent-audit-kit           # into the current environment
```

Three extras add optional parts: `taint` (data flow through tool handlers in
TypeScript, JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP), `verify`
(`aak verify-bundle --signature`) and `pdf` (`aak report` as a PDF):

```bash
pip install "agent-audit-kit[taint,verify,pdf]"
```

## Docker

```bash
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z scan /project
```

The image includes the `taint` extra. [Verify a release](verify.md) checks its
provenance.

## Standalone binaries

Each GitHub Release, from the one whose CHANGELOG entry adds them, carries a
binary that needs no Python, for six platforms:

| Platform | Archive | Extras inside |
|---|---|---|
| Linux x86_64 | `agent-audit-kit_X.Y.Z_linux_amd64.tar.gz` | taint, verify, pdf |
| Linux arm64 | `agent-audit-kit_X.Y.Z_linux_arm64.tar.gz` | taint, verify, pdf |
| macOS Apple silicon | `agent-audit-kit_X.Y.Z_darwin_arm64.tar.gz` | taint, verify, pdf |
| macOS Intel | `agent-audit-kit_X.Y.Z_darwin_amd64.tar.gz` | taint, pdf |
| Windows x64 | `agent-audit-kit_X.Y.Z_windows_amd64.zip` | taint, verify, pdf |
| Windows arm64 | `agent-audit-kit_X.Y.Z_windows_arm64.zip` | taint, pdf |

macOS Intel and Windows arm64 have no `verify`: a package it needs publishes no
build for them (cryptography for macOS Intel, rfc3161-client for Windows arm64).
There, `aak verify-bundle --signature` exits 2 and says so; verify with the
`pip` install instead. Everything else works the same on all six.

The Linux binaries need glibc 2.28 or later (RHEL 8, Debian 10, Ubuntu 20.04 and
later); they do not run on Alpine or other musl systems. The macOS binaries are
built and tested on macOS 15.

### Linux and macOS

```bash
V=X.Y.Z
A=agent-audit-kit_${V}_linux_amd64
curl -fLO "https://github.com/sattyamjjain/agent-audit-kit/releases/download/v$V/$A.tar.gz"
tar -xzf "$A.tar.gz"
"./$A/aak" --version
```

Use `darwin_arm64` or `darwin_amd64` in `A` on a Mac. To run `aak` from
anywhere, link it into a directory on your PATH:

```bash
ln -s "$PWD/$A/aak" ~/.local/bin/aak
```

`aak` finds its `_internal/` directory through the link. Keep the unpacked
directory whole: `aak` copied anywhere without `_internal/` does not start.

### Windows

```powershell
$V = "X.Y.Z"
$A = "agent-audit-kit_${V}_windows_amd64"
Invoke-WebRequest "https://github.com/sattyamjjain/agent-audit-kit/releases/download/v$V/$A.zip" -OutFile "$A.zip"
Expand-Archive "$A.zip" -DestinationPath .
& ".\$A\aak.exe" --version
```

Use `windows_arm64` in `$A` on an Arm PC, and add the unpacked directory to your
PATH to run `aak` from anywhere.

### What is in the archive

- `aak`, and `agent-audit-kit`, the same program under its other name (a link on
  Linux and macOS, a copy on Windows).
- `_internal/`: Python 3.12, agent-audit-kit and the packages it uses, with the
  feeds and rule data a scan reads. A scan stays offline, as it does with `pip`.
- `LICENSE`, and `licenses/` with each bundled package's licence and an
  `INDEX.txt` naming them.

The archive is about 40 to 45 MB, and 90 to 120 MB unpacked.

### Not code-signed yet

The executables carry no Apple Developer ID or Microsoft Authenticode signature.
What they do carry is SLSA build provenance and a signed checksums file, which
[Verify a release](verify.md#the-standalone-binaries) checks.

- **macOS**: a binary downloaded with `curl` runs. One downloaded with a browser
  is quarantined, and macOS refuses to open it. Check it as
  [Verify a release](verify.md#the-standalone-binaries) shows, then clear the
  flag: `xattr -dr com.apple.quarantine agent-audit-kit_X.Y.Z_darwin_arm64`.
- **Windows**: SmartScreen may warn on a browser download, and antivirus
  products sometimes flag programs built with PyInstaller, as these are. Check
  the archive against its attestation first. If your antivirus flags a release
  that verifies, report the false positive to the vendor and open an issue, so
  others see it.

## Package managers

These install the standalone binaries above, so they need no Python either.
This table marks a channel available once `aak --version` has run from an
install through it; until then, the archives above are the tested route.

| Manager | Install | Status |
|---|---|---|
| Homebrew (macOS, Linux) | `brew install sattyamjjain/tap/agent-audit-kit` | published, not yet verified |
| Scoop (Windows) | `scoop bucket add sattyamjjain https://github.com/sattyamjjain/scoop-bucket`, then `scoop install sattyamjjain/agent-audit-kit` | published, not yet verified |
| winget (Windows) | `winget install Sattyamjjain.AgentAuditKit` | pending |
| aqua | `aqua g -i sattyamjjain/agent-audit-kit` | listed, not yet verified |
| mise | `mise use github:sattyamjjain/agent-audit-kit` | needs no listing, not yet verified |

Published means a release has written the formula to
`sattyamjjain/homebrew-tap`, or the manifest to `sattyamjjain/scoop-bucket`.
Listed means aqua's standard registry carries the package, from registry
v4.601.0 on. winget lists it once Microsoft's moderators approve its first
version, which is in review. mise's `github:` backend reads the release assets
directly, so it needs no listing.

The release workflow writes the Homebrew formula, the Scoop manifest and the
winget manifests from a release's checksums file, so they name that release's
archives and their SHA-256, which the manager checks before it unpacks anything.
Those jobs wait for a maintainer's approval, and until a release's is given the
tap and the bucket keep the previous release. aqua checks the checksums file and
each archive's build provenance. The macOS Intel and Windows arm64 notes above
apply to these installs too.

Homebrew keeps the unpacked directory under its `libexec` and links `aak` and
`agent-audit-kit` into its `bin`. winget adds the unpacked directory to PATH
instead of a link, because `aak.exe` needs `_internal\` beside it, so open a
new terminal after installing.
