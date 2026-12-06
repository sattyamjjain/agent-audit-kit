# Support

AgentAuditKit is maintained by one person,
[Sattyam Jain](https://github.com/sattyamjjain), as an open-source project.
Support is best effort, through the channels below.

## Where to go

| You have | Go to |
|---|---|
| A bug: a crash, an INCOMPLETE scan, a wrong exit code, a rule that misses a real problem in your project | [A bug report](https://github.com/sattyamjjain/agent-audit-kit/issues/new?template=bug_report.md) |
| A question, or a finding you think is a false positive | [Discussions Q&A](https://github.com/sattyamjjain/agent-audit-kit/discussions/categories/q-a) |
| An idea for a rule or a feature | [A feature request](https://github.com/sattyamjjain/agent-audit-kit/issues/new?template=feature_request.md) |
| A security vulnerability in AgentAuditKit itself | [A private advisory](https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new), as [SECURITY.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/SECURITY.md) describes. Never a public issue |
| A conduct concern | The contacts in [CODE_OF_CONDUCT.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CODE_OF_CONDUCT.md) |

Before reporting a false positive, run `aak rule show RULE-ID`: it prints the
rule's known limitations offline, and the case may already be one of them.

## What to include

- The output of `aak --version`, and how you installed it (pip, the container
  image and its tag, or the GitHub Action and its ref).
- The full command line, and your `.agent-audit-kit.yml` if there is one.
- The rule id, and the smallest file that reproduces the problem. Take
  secrets out first: evidence is masked, but the file you attach is not.
- For a finding, its entry from `aak scan PATH --format json`. Read the
  evidence before you paste it.
- For an INCOMPLETE scan, the lines the scan printed under INCOMPLETE: each
  names the scanner, and for a refused file the file and the reason.

## What to expect

There is no response time for issues or questions. Security reports are
triaged against the targets in SECURITY.md; those are targets, not a promise,
and the measured response times are on the
[CVE-to-rule latency](../cve-latency.md) page.

## Supported versions

Only the latest release is supported. Fixes, security fixes included, ship in
a new release; nothing is backported to an older one. Upgrade to the latest
release before reporting a bug, and see the [versioning policy](versioning.md)
for what an upgrade can change.
