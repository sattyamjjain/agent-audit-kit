# For auditors

A team that runs AI agents has handed you an AAK evidence bundle. You audit them
against NSA's MCP guidance, the Five Eyes agentic AI guidance, CERT-In's AI
Security Auditing Guidelines, or a framework such as SOC 2. This page says what
the bundle is, which of the five records those documents ask for it bears on,
how to check it, and where it stops.

## What the bundle is

One zip that `aak evidence create` writes from one scan of a project's files:
the scan as JSON, SARIF and HTML, the SBOM, AI-BOM and CBOM, the OpenVEX
document, a report per framework, the rule bundle the scan ran, the tool pins,
and a `manifest.json` that lists every file's SHA-256 and the git commit
scanned. The team can sign the manifest with Sigstore. Built from one commit
with the same `SOURCE_DATE_EPOCH`, two bundles carry the same bytes.
[Evidence bundles](../evidence.md) lists every file.

Start with `auditor-index.md` in the bundle. It sorts the bundle by the five
records below, and for each it names the files and rules, gives this scan's
findings, says what no file can show, and names the run-time layer that holds
the rest.

## The five records

| Record | What the bundle shows | What no file can show | Held at run time by |
|---|---|---|---|
| Inventory of agents, tools and servers | The MCP servers and agent SDKs the project's files declare (SBOM, AI-BOM, scan.json); whether an org policy's allow list judged them | Servers and tools added at run time or configured on machines not scanned; whether the inventory is approved without an org policy | The registry or MCP gateway that admits servers; `aak discover` run on each machine |
| Least-privilege evidence | Configured grants: wildcard allows, missing deny rules, sandbox off, filesystem-root access, broad OAuth scopes | The permissions held while the agent ran; whether a deny rule stopped a call | The host's permission settings as deployed; a policy enforcement point (an MCP gateway, or a permission layer such as agent-airlock); IAM records |
| Human-approval gates | Configured gates: auto-approval, bypass modes, hooks that fail open, publish jobs with no approval environment | That a person approved or refused an action; that a gate cannot be bypassed another way (a test, CERT-In s.10.4) | The host's approval records and transcripts; the enforcement point's decision log; the CI system's review log |
| Per-tool-call logs | Logging switched off in config, and tools that log caller input unescaped | That any call was logged, kept, synchronised or protected from change | The host's audit log; an MCP gateway's or proxy's call log (`aak proxy` writes one); the SIEM |
| Change control | The commit scanned, every file's hash, the tool pins and drift since them, unpinned launches and actions; `aak diff` on two bundles' `scan.sarif` | Who approved a change and whether it was reviewed; that the deployed config is this commit | The change-management system (reviews, branch protection, tickets); deployment records; a scheduled `aak verify --live` |

## Check a bundle

```bash
aak evidence verify evidence.zip
aak evidence verify evidence.zip --signature \
  --signer-identity https://github.com/OWNER/REPO/.github/workflows/evidence.yml@refs/heads/main \
  --signer-issuer https://token.actions.githubusercontent.com
```

The first checks every file against `manifest.json`. The second also checks
that the manifest was signed by the identity you name, from the issuer you
name; ask the team which workflow signs, and refuse a signature from any other.
`verify` exits 0 when everything matches, 1 when something does not (each
problem is listed), and 2 when the file is not a bundle or the signature cannot
be checked. The manifest's `project.git.commit` is the commit scanned, and
`dirty` says whether the tree differed from it. To reproduce a bundle, check out
that commit and run the same AAK release with the same `SOURCE_DATE_EPOCH`;
[Evidence bundles](../evidence.md#the-same-tree-gives-the-same-bytes) lists
what can still differ, such as a feed's age.

## Frameworks

Each bundle files one report per framework under `frameworks/`, and
`aak report . --framework KEY` writes one as PDF or text:
`soc2`, `iso27001`, `iso42001`, `hipaa`, `nist-ai-rmf`, `eu-ai-act`,
`eu-ai-act-art50`, `eu-ai-act-art55`, `nsa-mcp-csi-2026`, `india-dpdp`,
`rbi-mrm-2026`, `cert-in-ai-audit-2026`, `nist-800-53`, `nist-800-171`,
`singapore-agentic`, `alabama-dppa`, `tennessee-sb1580`, `colorado-admt`, and
`mcp-2026-roadmap`, which maps findings to the MCP 2026 roadmap and is not
counted as a compliance framework.

The `cert-in-ai-audit-2026` mapping is derived: it is AAK's reading of CERT-In's
AI Security Auditing Guidelines v1.0 (CISG-2026-04, 4 November 2026) by section
number, reviewed by neither CERT-In nor an auditor. Its control names are AAK's
short words, not the document's text, so read each clause in the document. The
clauses a scan of files cannot evidence (risk tier, operating effectiveness, the
logs and approvals of a running system, emergency stop, testing, monitoring) are
listed apart in that report, and never as PASS.

`nist-800-53` (the FedRAMP Rev. 5 Moderate baseline) and `nist-800-171`
(Rev. 2, for CMMC Level 2 and DFARS 252.204-7012) map a small slice of long
control lists, and each report says how many controls it maps out of how many.
[For federal contractors](federal-contractors.md) lists every row and why.

None of these documents' authors reviewed AAK or these mappings.

## Limits

- The bundle is evidence of configured design, never of operating
  effectiveness: CERT-In s.7.5 asks for more than design documents before a
  control is called effective.
- It covers the files of one project at one commit. A machine's own agent
  configs are read by `aak scan --machine` and `aak discover`, which name hosts
  and users and so stay out of the bundle.
- A rule that found nothing shows only that: no finding in the files the scan
  read. A framework report's NO FINDING means the same. A control whose rules had no
  file to read is NOT ASSESSED, and "Controls with no finding" never counts it.
- A scan sets no risk tier.
- A mapping is not an audit opinion.
- A bundle covers the rules and advisories of its AAK release and feeds; an
  older bundle says nothing about anything published after it.

See also [For security reviewers](security-reviewers.md), on how far to trust
a finding, and [what AAK does not do](../coverage/out-of-scope.md).
