# Threat model

AgentAuditKit's threat model is
[docs/trust/threat-model.md](docs/trust/threat-model.md), also on the
[documentation site](https://sattyamjjain.github.io/agent-audit-kit/docs/trust/threat-model/).
It covers:

- what an attacker could do to the machine that runs a scan, to the verdict a
  scan gives and to the data it handles, and what the code does about each;
- [the development and CI environment](docs/trust/threat-model.md#the-development-and-ci-environment),
  including the AI coding agents that build AAK and the untrusted text they
  read;
- [what is not a vulnerability](docs/trust/threat-model.md#what-is-not-a-vulnerability);
- how to check a release.

To report a weakness in AAK, follow [SECURITY.md](SECURITY.md).
