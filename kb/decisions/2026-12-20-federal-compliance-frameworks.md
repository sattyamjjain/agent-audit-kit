---
date: 2026-12-20
decided_by: Sattyam Jain (owner), confirmed in the AAK session on 20 Dec 2026 (first relayed by the ForMe session)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: ForMe session's order of 20 Dec 2026 (Market Signals); his yes in the AAK session the same day; the federal-compliance branch
---
AAK adds two compliance frameworks for FedRAMP, CMMC and DFARS work: `nist-800-53` (NIST SP 800-53
Rev. 5 controls in the FedRAMP Rev. 5 Moderate baseline) and `nist-800-171` (NIST SP 800-171
Rev. 2, the revision CMMC Level 2 and DFARS 252.204-7012 require). This lands during the Q1 2027
programme and overrides its ruling R1 (no new frameworks) for this one change; it ships in the first
release on or after 5 Jan 2027.

Each maps only controls a rule reads in files, and pairs each 800-171 row with the 800-53 control
NIST's Appendix D gives for it, over the same rules. Each report prints how many controls of the
whole list it maps (`frameworks.Scope`, counted from `output/federal_baselines.py`), so a PASS is
not read as the framework. Rev. 2 is mapped because 32 CFR 170.14(c)(3) and the DFARS 252.204-7012
text in Class Deviation 2026-O0025, Revision 3 both name it; the codified clause names no revision.
SC-13 is not mapped (FedRAMP asks for FIPS-validated cryptography, which no rule reads, and the
AAK-PQC-* rules read post-quantum readiness), and 3.5.10 is not used for hard-coded credentials (its
discussion is the verifier's hashed copy).

Why: Market Signals: Cognition's federal Contracts Manager role (4 Dec 2026) names FedRAMP, CMMC and
DFARS 252.204-7012, so teams selling agents into those programmes need a report in their own terms.
