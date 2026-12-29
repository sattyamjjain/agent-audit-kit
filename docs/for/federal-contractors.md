# For federal contractors: FedRAMP, CMMC and DFARS

A cloud service under FedRAMP is judged against NIST SP 800-53 controls. A
defense contractor under CMMC Level 2 or DFARS 252.204-7012 is judged against
NIST SP 800-171. AAK maps its findings to both:

```bash
aak scan . --compliance nist-800-53     # FedRAMP Rev. 5 Moderate baseline
aak scan . --compliance nist-800-171    # NIST SP 800-171 Rev. 2
aak report . --framework nist-800-171 --format pdf
```

Read this page before you put either report in front of an assessor.

## A scan covers a small slice

AAK reads an agent's files: MCP configs, agent settings, tool code, lockfiles,
CI workflows. Most controls in these frameworks are about people, policy,
facilities, procedures and how a running system behaves, and no file shows
those. So each framework maps only the controls a rule actually reads:

- `nist-800-53` maps 11 of the 323 controls and control enhancements in the
  FedRAMP Rev. 5 Moderate baseline.
- `nist-800-171` maps 8 of the 110 security requirements in NIST SP 800-171
  Rev. 2.

Every report prints the same figures above its controls, and again under them.
A control the report does not list is not judged. A PASS means only that no
rule mapped to that control found anything in the files scanned, and a control
whose rules had no file to read is NOT ASSESSED and not counted as met. Each row is
evidence about configured design, never a finding that a control is met or
operating. A mapping is not an assessment, and neither NIST, FedRAMP nor DoD
reviewed these.

## Which baseline and which revision

**FedRAMP.** The 323 are every control and enhancement on the Moderate Baseline
sheet of FedRAMP's Security Controls Baseline workbook
([fedramp.gov/legacy](https://www.fedramp.gov/legacy/assets/LEGACY%20FedRAMP_Security_Controls_Baseline.xlsx)).
Its cover sheet carries FedRAMP's legacy notice of 23 June 2026: the
Consolidated Rules for 2026 replace it, and they list Rev5 baselines by
certification class instead of impact level (rule FRC-CSF-BSL in
[fedramp-consolidated-rules.json](https://github.com/FedRAMP/rules)). The
Class C list is the Moderate list without CA-5, 322 controls, and FedRAMP says
a class is not a one-for-one replacement for Moderate. Every control mapped
here is in both lists. FedRAMP stops taking new Rev5 certifications on
11 June 2027.

**CMMC and DFARS.** The revision is NIST SP 800-171 Rev. 2, February 2020
(includes updates as of January 28, 2021), because both rules name it as of
December 2026:

- CMMC: 32 CFR 170.14(c)(3) says the Level 2 requirements "are identical to the
  requirements in NIST SP 800-171 R2", and 170.4 counts "the 110 Level 2
  requirements". Section 170.2(a)(9) incorporates Revision 2 by reference. Part
  170 was last amended on 16 December 2024
  ([eCFR](https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170),
  current to 17 December 2026).
- DFARS: the codified clause 252.204-7012 (MAY 2024) names only the 800-171
  revision "in effect at the time the solicitation is issued or as authorized by
  the Contracting Officer"
  ([acquisition.gov](https://www.acquisition.gov/dfars/252.204-7012-safeguarding-covered-defense-information-and-cyber-incident-reporting.)).
  Contracting officers use the text in Class Deviation 2026-O0025, Revision 3,
  of 3 September 2026, which replaces DFARS part 240 under the FAR overhaul.
  Its clause 252.204-7012 (JUN 2026), paragraph (b)(2)(i), names Revision 2,
  and its memo says the clause "requires baseline compliance with NIST SP
  800-171 Rev 2"
  ([DoD class deviations](https://www.acq.osd.mil/dpap/dars/dfars_far_overhaul_class_deviations.html)).
  DoD's list of deviations in effect no longer shows Class Deviation
  2024-O0013, Revision 1, which also named Revision 2; it is on the 2024
  archive page.
- The same memo implements the DoW CIO's memo of 13 July 2026 that suspends
  the move to CMMC Phase 2. That changes when certification is required, not
  the revision.

NIST withdrew Revision 2 on 14 May 2024 in favour of Revision 3. Until a rule
names Revision 3, AAK maps Revision 2.

## NIST SP 800-53 rows

| Control | Rules | Why these rules |
|---|---|---|
| `AC-6` Least Privilege | AAK-AGENT-SHARED-RES-AUTHZ-001, AAK-AGENT-TRUST-002, AAK-AST03-001, AAK-AST03-002, AAK-CODEX-002, AAK-CODEX-003, AAK-HOOK-006, AAK-MCP-010, AAK-OAUTH-003, AAK-OAUTH-SCOPE-001, AAK-ROUTINE-001, AAK-TRUST-003, AAK-TRUST-004, AAK-TRUST-006, AAK-TRUST-010 | Each reads a grant broader than the task needs: wildcard allows, no deny rules, sandbox off, filesystem-root access, broad OAuth scopes. The same list as the evidence bundle's least-privilege record. |
| `AU-12` Audit Record Generation | AAK-MCP-AUDIT-001, AAK-MCP-AUDIT-002, AAK-ROUTINE-003, AAK-TELEMETRY-OFF-001 | Each reads tool-call logging or telemetry export switched off in a config, so no record is generated. |
| `CM-3` Configuration Change Control | AAK-AST02-001, AAK-GHA-IMMUTABLE-001, AAK-MCP-005, AAK-MCP-007, AAK-MCP-CARD-003, AAK-RUGPULL-001, AAK-RUGPULL-002, AAK-RUGPULL-003, AAK-SKILL-INSTALL-UNPINNED-002, AAK-SUPPLY-001, AAK-SUPPLY-004 | Each reads something that can change with no review: an unpinned package, action or launcher, no lockfile, a server card with no signature, or a tool definition that drifted from its pin. The evidence bundle's change-control list. |
| `CM-7(5)` Least Functionality, Authorized Software: Allow-by-exception | AAK-ORGPOLICY-PACKAGE-DENIED-001, AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001, AAK-ORGPOLICY-SERVER-DENIED-001, AAK-ORGPOLICY-SERVER-UNAPPROVED-001, AAK-TRUST-001, AAK-TRUST-007 | Each reads software that runs outside an allow list, or a client with no allow list. The org policy's host lists judge endpoints, not software, and are left out. |
| `IA-2` Identification and Authentication (Organizational Users) | AAK-AGENT-SERVER-NOAUTH-001, AAK-AUTH-PREFIX-001, AAK-AZURE-MCP-NOAUTH-001, AAK-MCP-001, AAK-MCP-011, AAK-MCP-020, AAK-MCP-HTTP-NOAUTH-SERVER-001, AAK-MCP-META-001, AAK-MCP-NOAUTH-DEFAULT, AAK-MCP-SIDECAR-NOAUTH-001, AAK-MCP-TRANSPORT-SESSION-UNAUTH-001 | Each reads a server that serves calls without authenticating the caller. |
| `IA-5(7)` Authenticator Management, No Embedded Unencrypted Static Authenticators | AAK-AUTH-PLACEHOLDER-KEY-001, AAK-GHA-SECRET-DUMP-001, AAK-LLMGW-001, AAK-MCP-003, AAK-SECRET-001, AAK-SECRET-002, AAK-SECRET-003, AAK-SECRET-004, AAK-SECRET-005, AAK-SECRET-007, AAK-SECRET-008, AAK-SECRET-009, AAK-SECRET-010, AAK-SPLUNK-MCP-TOKEN-LEAK-001, AAK-SPLUNK-TOKLOG-001 | Each reads a credential kept unencrypted where it persists: a committed file, a config, code, a log. FedRAMP's guidance for IA-5(7) calls prohibited static storage "any storage where unencrypted authenticators, such as passwords, persist beyond the time required to complete the access process", so the three log rules count. |
| `SC-8(1)` Transmission Confidentiality and Integrity, Cryptographic Protection | AAK-A2A-004, AAK-A2A-017, AAK-MCP-017, AAK-TRANSPORT-001, AAK-TRANSPORT-002, AAK-TRUST-008 | Each reads a cleartext transport, certificate checks turned off, or a proxy or CA override that lets a third party read the traffic. |
| `SI-2` Flaw Remediation | every per-CVE version pin, plus AAK-KNOWN-VULN-001, AAK-KNOWN-VULN-002, AAK-KNOWN-VULN-003 | Each reads a release a published advisory lists as affected (declared, locked, installed or launched), or a launch with no pinned release of a package that has affected ones: a flaw not yet corrected. |
| `SI-3` Malicious Code Protection | AAK-MALICIOUS-EXTENSION-001, AAK-MALICIOUS-RELEASE-001, AAK-MALICIOUS-RELEASE-002, AAK-SKILL-INSTALL-MALICIOUS-001 | Each reads a release or extension listed as malware that the project declares, locks, installs or launches, or that a skill tells the agent to install. |
| `SI-7` Software, Firmware, and Information Integrity | AAK-MCP-CARD-003, AAK-RUGPULL-001, AAK-RUGPULL-002, AAK-RUGPULL-003 | The RUGPULL rules read a tool definition changed, added or removed since `aak pin` recorded it: an integrity check that found a change. AAK-MCP-CARD-003 reads a server card with no signature or provenance, which leaves the client nothing to verify. |
| `SI-10` Information Input Validation | every AAK-TAINT-* rule except AAK-TAINT-008, plus AAK-LOGINJ-001, AAK-MCP-HEADER-CLASS-001, AAK-PROMPT-DELIMITER-001, AAK-PROMPT-TEMPLATE-001, AAK-PRTITLE-IPI-001, AAK-SHELL-QUOTED-INTERP-001, AAK-SPRING-AI-FILTER-EXPR-001 | Each reads caller input that reaches a shell, eval, file, HTTP, SQL, deserialization, template, prompt or log sink unchecked. AAK-TAINT-008 counts sink kinds whether or not input reaches them, so it is left out. |

## NIST SP 800-171 Rev. 2 rows

Each row reads the same rules as the 800-53 control NIST's own mapping table
(Appendix D of the publication) gives for it.

| Requirement | Rules | Why these rules |
|---|---|---|
| `3.1.5` Employ the principle of least privilege, including for specific security functions and privileged accounts. | AAK-AGENT-SHARED-RES-AUTHZ-001, AAK-AGENT-TRUST-002, AAK-AST03-001, AAK-AST03-002, AAK-CODEX-002, AAK-CODEX-003, AAK-HOOK-006, AAK-MCP-010, AAK-OAUTH-003, AAK-OAUTH-SCOPE-001, AAK-ROUTINE-001, AAK-TRUST-003, AAK-TRUST-004, AAK-TRUST-006, AAK-TRUST-010 | As `AC-6`: grants broader than the task needs. |
| `3.3.1` Create and retain system audit logs and records to the extent needed to enable the monitoring, analysis, investigation, and reporting of unlawful or unauthorized system activity. | AAK-MCP-AUDIT-001, AAK-MCP-AUDIT-002, AAK-ROUTINE-003, AAK-TELEMETRY-OFF-001 | As `AU-12`: logging switched off in a config. |
| `3.4.3` Track, review, approve or disapprove, and log changes to organizational systems. | AAK-AST02-001, AAK-GHA-IMMUTABLE-001, AAK-MCP-005, AAK-MCP-007, AAK-MCP-CARD-003, AAK-RUGPULL-001, AAK-RUGPULL-002, AAK-RUGPULL-003, AAK-SKILL-INSTALL-UNPINNED-002, AAK-SUPPLY-001, AAK-SUPPLY-004 | As `CM-3`: what runs is unpinned or drifted, so a change is never reviewed. |
| `3.4.8` Apply deny-by-exception (blacklisting) policy to prevent the use of unauthorized software or deny-all, permit-by-exception (whitelisting) policy to allow the execution of authorized software. | AAK-ORGPOLICY-PACKAGE-DENIED-001, AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001, AAK-ORGPOLICY-SERVER-DENIED-001, AAK-ORGPOLICY-SERVER-UNAPPROVED-001, AAK-TRUST-001, AAK-TRUST-007 | As `CM-7(5)`: software outside an allow list, or no allow list. |
| `3.5.2` Authenticate (or verify) the identities of users, processes, or devices, as a prerequisite to allowing access to organizational systems. | AAK-AGENT-SERVER-NOAUTH-001, AAK-AUTH-PREFIX-001, AAK-AZURE-MCP-NOAUTH-001, AAK-MCP-001, AAK-MCP-011, AAK-MCP-020, AAK-MCP-HTTP-NOAUTH-SERVER-001, AAK-MCP-META-001, AAK-MCP-NOAUTH-DEFAULT, AAK-MCP-SIDECAR-NOAUTH-001, AAK-MCP-TRANSPORT-SESSION-UNAUTH-001 | As `IA-2`: a server that does not authenticate its caller. |
| `3.13.8` Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI during transmission unless otherwise protected by alternative physical safeguards. | AAK-A2A-004, AAK-A2A-017, AAK-MCP-017, AAK-TRANSPORT-001, AAK-TRANSPORT-002, AAK-TRUST-008 | As `SC-8(1)`: cleartext or interceptable transport. |
| `3.14.1` Identify, report, and correct system flaws in a timely manner. | every per-CVE version pin, plus AAK-KNOWN-VULN-001, AAK-KNOWN-VULN-002, AAK-KNOWN-VULN-003 | As `SI-2`: a release a published advisory lists as affected. |
| `3.14.2` Provide protection from malicious code at designated locations within organizational systems. | AAK-MALICIOUS-EXTENSION-001, AAK-MALICIOUS-RELEASE-001, AAK-MALICIOUS-RELEASE-002, AAK-SKILL-INSTALL-MALICIOUS-001 | As `SI-3`: a release or extension listed as malware. |

## Left out on purpose

- **`SC-13` and `3.13.11`, cryptographic protection.** FedRAMP's SC-13 parameter
  and 3.13.11 ask for FIPS-validated (or NSA-approved) cryptography. No rule
  reads whether a module is validated. The AAK-PQC-* rules read post-quantum
  readiness, which neither asks for, so their findings go to Unmapped.
- **`3.5.10` for hard-coded credentials.** Its discussion is about salted
  one-way hashes of stored passwords, the verifier's copy. A key a client keeps
  in order to send it cannot be hashed. 800-53 has `IA-5(7)` for this, and
  800-171 Rev. 2 has no requirement for it, so secret findings go to Unmapped
  in the `nist-800-171` report.
- **Input validation and integrity checks in 800-171.** Rev. 2 has no
  requirement for `SI-10` or `SI-7`, so taint findings go to Unmapped there.
  Pin drift and the unsigned server card still count under `3.4.3`.
- **Host allow lists.** The org policy's host lists (AAK-ORGPOLICY-HOST-*)
  judge endpoints. NIST's discussion of `CM-7(5)` says the allow-list idea
  "may also be applied to" addresses and websites, but the control itself
  lists software programs, so they stay out of that row.
- **Human approval of an agent's actions.** AAK reads approval gates (the
  evidence bundle's approval record), but no control in either list asks a
  person to approve an action an agent takes. Those findings go to Unmapped.
- Licence and privacy-statute findings, and composition chains, match no
  control in either list.

## Limits

- The figures above are counted from the control lists in
  `agent_audit_kit/output/federal_baselines.py`, which say where each list came
  from. A test pins them, so a changed row changes the figures in the same
  change.
- An organization-defined parameter (a FedRAMP assignment such as SI-2's
  30-day window) is never read: a finding says a flaw exists, not how old it is.
- A scan covers one project's files at one commit. See
  [For auditors](auditors.md) for evidence bundles, and
  [what AAK does not do](../coverage/out-of-scope.md).
