# Support

AgentAuditKit is maintained by one person, so support is best effort, with no
response time. The full page is
[docs/trust/support.md](docs/trust/support.md).

- **A bug** (a crash, an INCOMPLETE scan, a wrong exit code, a rule that
  misses a real problem): open a
  [bug report](https://github.com/sattyamjjain/agent-audit-kit/issues/new?template=bug_report.md).
- **A question, or a finding you think is a false positive**: ask in
  [Discussions Q&A](https://github.com/sattyamjjain/agent-audit-kit/discussions/categories/q-a).
  `aak rule show RULE-ID` prints a rule's known limitations first.
- **A security vulnerability in AgentAuditKit**: report it privately through
  a [security advisory](https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new),
  as [SECURITY.md](SECURITY.md) describes. Never in a public issue.

Include the output of `aak --version` and how you installed it, the command
line, the rule id, and the smallest file that reproduces the problem, with
secrets taken out.

Only the latest release is supported: fixes ship in a new release and are not
backported.
