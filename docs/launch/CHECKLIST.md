# Launch checklist — things only you can do

Everything that does not need your identity or credentials is already done. This
file lists what is left, with the exact commands, and is written against the
**current** state of the repository rather than the state it had when the
original was drafted.

> **Rewritten 2026-09-12.** The previous version was titled "v0.3.0 launch
> checklist" and was never executed; the repository was at v0.6.1 by then. Several of
> its steps had since been completed by other work and are marked done below
> rather than left as open boxes, because a checklist that asks you to redo
> finished work is one you stop reading.

## Current state, for the copy you will write

| | agent-audit-kit |
|---|---|
| Version | whatever `pyproject.toml` declares (PyPI, GHCR, GitHub Releases, Sigstore-signed bundle) |
| Rules / scanners | **<!-- rule-count:total -->879<!-- /rule-count --> rules** across 14 security categories (<!-- rule-count:detection -->427<!-- /rule-count --> detection rules and <!-- rule-count:pins -->452<!-- /rule-count --> per-CVE version pins), 156 scanner modules |
| Compliance frameworks | **<!-- framework-count:total -->18<!-- /framework-count -->** |
| CVE-to-rule latency | generated in `docs/cve-latency.md`; quote both medians from there, never from memory: the response median counts days from NVD publication to the merge to `main`, not to a release, and only CVEs handled within 30 days; the other covers every measured CVE |
| Stars | read the repository page on the day you post |
| Licence | Apache-2.0 |

The counts above are in phrasings `make count-check` reads, so they cannot go
stale unnoticed. The version, the latency and the stars move on their own
schedule, so the table points at where they live instead of copying them. The
table used to copy all of them, and went on showing an old rule count, version
and median long after each had moved. Regenerate before posting rather than
trusting it:

```bash
python -c "import agent_audit_kit as a; print(a.RULE_COUNT, a.SCANNER_COUNT)"
python -c "from agent_audit_kit.output.frameworks import FRAMEWORK_COUNT; print(FRAMEWORK_COUNT)"
grep -A4 '| Median |' docs/cve-latency.md
```

## Already done — no action needed

- [x] PyPI Trusted Publisher (OIDC) — releases publish without a token
- [x] GitHub Pages live at https://sattyamjjain.github.io/agent-audit-kit/ (HTTP 200)
- [x] MCP Security Index publishing on schedule
- [x] Sigstore-signed rule bundle + CycloneDX/SPDX SBOM on every release
- [x] Docker image to GHCR, nightly rebuild
- [x] Release workflow green end to end
- [x] The release job prints the rendered About line in its run summary (you paste it, see 1)

## 1. The About text, by hand

There is no `REPO_ADMIN_TOKEN`, on purpose: a token with Administration write
could delete the repository from an unreviewed tag job
(`kb/decisions/2026-12-10-no-admin-tokens.md`). After a release that moves the
rule, category or framework count, set the About text yourself and check it:

```bash
gh repo edit sattyamjjain/agent-audit-kit \
  --description "$(PYTHONPATH=. python scripts/render_repo_metadata.py)"
PYTHONPATH=. python scripts/render_repo_metadata.py --check-live sattyamjjain/agent-audit-kit
```

## 2. VS Code Marketplace + Open VSX

Done. The extension's version is the package's, moved at each release cut, and
release.yml's "Publish the VS Code extension" job publishes each tag's `.vsix`
to the Visual Studio Marketplace and Open VSX (`docs/RELEASING.md` section 8).
If that job prints a skip notice, the same section lists what it needs.

## 3. GitHub Marketplace listing for the Action

Done. The listing is live at
https://github.com/marketplace/actions/agentauditkit-mcp-security-scan and
showed v0.7.12 on 2026-12-19.

## 4. The posts

Drafts are in `docs/launch/`: `hn.md`, `reddit.md`, `x-thread.md`, `press.md`.
`scripts/check_counts.py` syncs only the counts written in its phrasings, and
the drafts no longer lead with a count. Their other figures (the Index size,
the false-positive rate, dates) were checked against the repo on 2026-12-19 and
drift on their own, so re-check each one before you post. The drafts were first
written in April, so re-read them for voice too.

Suggested order, spaced so moderators do not auto-flag:

1. Show HN (Tue/Wed, 08:00–09:00 ET). Post the canned first comment immediately.
2. `/r/netsec`, then `/r/mcp`, then `/r/ClaudeAI`, `/r/LocalLLaMA`, ~15 min apart.
3. X thread.
4. Press emails from `press.md`.

Stay in the HN thread for the first three hours and answer every top-level
comment.

## 5. Outreach that is drafted and unsent

- `launch/owasp-outreach.md` — OWASP MCP Top 10 / Agentic Security Initiative
- `launch/awesome-list-prs/` — PR bodies for the awesome-* lists
- `research/state-of-mcp-2026/blackhat-arsenal-abstract.md` and
  `blackhat-briefings-abstract.md` — check the current CFP deadlines before
  submitting; both were written against an earlier cycle

## What to lead with

The honest differentiators, in the order they hold up to scrutiny:

1. **Compliance-evidence output.** 18 compliance frameworks, among them EU AI
   Act Article 50 (transparency), which has applied since 2026-08-02, and
   Colorado SB 26-189 ADMT, which takes effect on 2027-01-01. Microsoft AGT
   maps the EU AI Act too, but no peer on `docs/comparisons.md` maps regional
   or US-state law. Every control row cites a real paragraph, and rows that
   cannot be evidenced say so instead of printing a tick.
2. **A published CVE-to-rule latency number**, generated from the ledger rather
   than asserted, with a guard that fails if the doc drifts. Quote the current
   response median and the all-CVE median together from `docs/cve-latency.md`
   on the day, not from this file, and say they count to the merge to `main`,
   not to the release.
3. **Pin and verify.** `aak pin` fingerprints a tool surface at approval and
   `aak verify` re-checks it later. Ramparts keeps baseline fingerprints too
   (`docs/comparisons.md`), so make the case with
   `examples/case-studies/deadbugz-delayed-metadata/`.
4. **SBOM + VEX as a pair**, joined on purl, with the VEX emitter refusing to
   claim `not_affected` because a static scan cannot establish it.

Do not lead with the rule count. Every scanner has one and it invites a
comparison that is not the interesting argument.
