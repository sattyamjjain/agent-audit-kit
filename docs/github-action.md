# GitHub Action reference

The Action runs the scanner in this repository's Docker image and writes SARIF.
It does **not** upload that SARIF to Code Scanning: add the
`github/codeql-action/upload-sarif` step, as below, with `security-events: write`.

The image is built on `python:3.13-slim`, pinned by digest, and CI runs the
full test suite on that Python version.

```yaml
permissions:
  security-events: write   # required for the upload
  contents: read
  issues: write            # only for comment-on-pr

steps:
  - uses: actions/checkout@v4
  - uses: sattyamjjain/agent-audit-kit@v0.7.16
    id: scan
    with:
      fail-on: high
    env:
      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}   # only for comment-on-pr
  - uses: github/codeql-action/upload-sarif@v4
    if: always()           # upload even when the scan step failed the build
    with:
      sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

What the SARIF carries is in the CLI reference's
[SARIF Integration](cli.md#sarif-integration) section.

### Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan |
| `severity` | `low` | Minimum severity to report: `critical`, `high`, `medium`, `low`, `info` |
| `fail-on` | `high` | Fail at this severity or above (`none` = never fail) |
| `format` | `sarif` | Output format: `sarif`, `json`, `json-v1`, `console`, `compact`, `junit`, `gitlab-sast`, `csv`, `html`. The counts and the `sarif-file` output read the report as SARIF, so keep `sarif` and add other formats with `extra-reports` |
| `upload-sarif` | | Deprecated name of `write-sarif`, removed in 0.9.0. When set, it prints a deprecation warning and its value is used for `write-sarif`. It never uploaded anything |
| `include-user-config` | `false` | Also read user-level state outside the project: `~/.claude.json`, `~/.claude/settings.json`, the npx and uv launcher caches, the editor extension folders, and the version of an installed LM Studio |
| `rules` | | Comma-separated rule IDs to run (default: all) |
| `exclude-rules` | | Comma-separated rule IDs to skip |
| `preset` | | A curated rule preset, such as `mcp-ox-2026-04`; the CLI's `--preset` |
| `ignore-paths` | | Comma-separated paths to exclude |
| `config` | | Path to `.agent-audit-kit.yml` |
| `comment-on-pr` | `true` | On a `pull_request` event with `GITHUB_TOKEN` in the step's env, post one sticky comment summarising the findings and update it on later runs. A Markdown table goes to the job summary on every run |
| `fingerprint-strategy` | `auto` | SARIF fingerprints: `auto` (content hash when the source is present, else location hash), `line-hash` (always content hash) or `disabled` |
| `update-feeds` | `true` | Run `agent-audit-kit update --nvd-days 0` before the scan, so the malicious-release and advisory feeds come from OSV that day (about 300 MB and 1.5 minutes) rather than from the copies bundled with the release, which each release refreshes within 2 days of its tag. NVD is not read; its entries are kept from the bundled feed. If the update fails the Action prints a warning and scans anyway, and the scan names any feed older than 3 days. `false` scans offline |
| `write-sarif` | `true` | Write the report to `agent-audit-results.sarif` in the workspace, set the `sarif-file` output to it, and, when `format` is `sarif`, print a notice naming the upload step to add. The Action never uploads itself. `false` keeps the report out of the workspace and leaves `sarif-file` unset |
| `baseline` | | A baseline file committed to the repository, written by `agent-audit-kit scan . --create-baseline FILE`, or a SARIF report from an earlier run. Findings recorded in it are suppressed, so the Action reports and gates only new ones. Empty uses the config's `baseline` key, if any. See [Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md) |
| `sarif-suppressed` | `omit` | Whether the SARIF keeps findings an `aak-ignore` comment, a waiver or the baseline suppressed (`include`, as results carrying `suppressions[]`) or leaves them out (`omit`). GitHub code scanning ignores `suppressions[]` and would open an alert for each included one, so the Action leaves them out unless you ask. The counts never include them |
| `badge-json` | | A path in the workspace, such as `.aak/badge.json`. After the scan the Action runs `agent-audit-kit score PATH --badge-json -o <this path>`, which writes a shields.io endpoint badge of the project's grade there and `NAME-provenance.json` beside it (release, rule-bundle SHA-256, commit, date, counts). The grade is read with every rule: the `rules`, `exclude-rules`, `preset`, `ignore-paths`, `config` and `baseline` inputs do not change it; only `aak-ignore` comments and the waivers and baseline in the project's own `.agent-audit-kit.yml` do. A file already at the path is removed first, and if the score does not finish the Action warns and leaves no badge. Empty writes none. [Secure your MCP server](guides/secure-your-mcp-server.md#publish-a-badge-others-can-verify) attests and publishes it |
| `feed-bundle` | | A path in the workspace to a feed bundle, a release's `aak-feeds-X.Y.Z.tar.gz` or one `agent-audit-kit update --export` wrote, with its `.sha256` file beside it. When set, the Action runs `agent-audit-kit update --import <this path>` before the scan instead of `update-feeds`, and downloads nothing. The image has no sigstore, so check the signature in an earlier step. A refused import is a warning, and the scan runs with the feeds already on hand. See [Air-gapped feeds](how-to/air-gapped-ci.md) |
| `extra-reports` | | More reports of the same scan, one `FORMAT=PATH` per line, such as `junit=aak-junit.xml` or `html=aak.html`; each is passed as `--extra-report` and holds the same findings as the SARIF. Paths are relative to the workspace; upload them with `actions/upload-artifact`. See [Output formats](reference/output-formats.md). Empty writes none |
| `org-policy` | | Your organization's policy, as `agent-audit-kit scan --org-policy` takes it: a path in the workspace, or an https URL ending `#sha256=<hex>`. Its floor holds the gate, severity, feed age, locked rules, ignored paths and waivers to what it sets, whatever the repository's `.agent-audit-kit.yml` says, and its allow and deny lists report MCP servers, hosts and packages (AAK-ORGPOLICY-*). Set it in the workflow your platform team owns. See [Org policy](how-to/org-policy.md) |
| `allow-policy-fetch` | `false` | `true` lets the scan download an `org-policy` URL: 10 seconds, 1 MB, public addresses only, and the bytes must match the URL's `#sha256=` pin |
| `require-policy-sha256` | | The SHA-256 the org policy in force must have. The scan exits 2 when it differs or no policy is in force, so a repository cannot drop or swap the policy its config names |
| `no-suppressions` | `false` | `true` passes `--no-suppressions`: the scan ignores the repository's `aak-ignore` comments and the waivers and baseline in its `.agent-audit-kit.yml`, so a pull request cannot accept its own findings by adding one. The `baseline` input is not used then, and the Action says so in a warning. The config's other keys (`rules`, `exclude-rules`, `ignore-paths`, `severity`, `fail-on`) still apply; an `org-policy` floor holds them. The `badge-json` grade still applies the repository's suppressions, as `agent-audit-kit score` does. See [Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md#scanning-a-repository-you-did-not-write). Added in v0.7.14: `@v0.7.13` and earlier ignore the input with an "Unexpected input" warning and keep the repository's suppressions. |

`fail-on` skips the instruction-file rules `AAK-AGENT-001`, `AAK-AGENT-003` and
`AAK-AGENT-006` until their precision is published. Their findings still land
in the SARIF at their severities, and the job summary counts them as not gating.
See the [exit codes](reference/exit-codes.md).

The Action always passes its `fail-on` input to the scan, so neither the CLI's
own default (`critical` from 0.7.0) nor a `fail-on` key in
`.agent-audit-kit.yml` changes when it fails.

### Outputs

| Output | Description |
|--------|-------------|
| `findings-count` | Total number of findings |
| `critical-count` | Count of CRITICAL findings |
| `high-count` | Count of HIGH findings |
| `sarif-file` | Path to the SARIF file, for the upload step; unset when `write-sarif` is `false` |
| `exit-code` | 0 = pass, 1 = findings at or above `fail-on`, 2 = error |

---
## VS Code Extension

A VS Code/Cursor extension is available in `vscode-extension/`:

```bash
cd vscode-extension && npm install && npm run compile
```

Provides inline diagnostics on file save with quick-fix suggestions.

---