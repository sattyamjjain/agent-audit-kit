# For procurement and vendor review

You are deciding whether AgentAuditKit may run in your environment. The
[trust pages](../trust/index.md) hold what a review asks for; this page says where to
find each answer.

| Question | Answer |
|---|---|
| Does it send our code or data anywhere? | A default scan makes no network connection. Every network use is a flag you pass, each listed with its endpoint on [Data handling](../trust/data-handling.md). The GitHub Action's `update-feeds` input is the one default that downloads, and it downloads public feeds only. |
| Is there an account, a server or telemetry? | No. AAK is one process on your machine or runner. |
| What is the licence? | Apache-2.0. |
| How do we know a release is the one the project built? | Each release carries signed build provenance and SBOMs; [Verify a release](../verify.md) checks every artifact. |
| What attacks on AAK itself were considered? | [Threat model](../trust/threat-model.md). |
| What happens if the maintainer stops? | [Maintainers and succession](../trust/succession.md). |
| Which versions are supported, and how are changes announced? | [Support](../trust/support.md) and [Versioning and deprecation](../trust/versioning.md). |
| How does it compare with OpenSSF's baseline? | [OSPS Baseline self-assessment](../trust/osps-baseline.md), one row per Level 1 control. |
| How are vulnerabilities reported? | [Disclosure policy](../disclosure-policy.md) and `SECURITY.md`. |
