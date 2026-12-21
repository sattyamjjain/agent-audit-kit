"""The two federal control lists the `nist-800-53` and `nist-800-171` frameworks are slices of.

A scan of an agent's files reads a few of these controls, so each framework
names the whole list it maps into (`frameworks.Scope`) and every report prints
how many rows it maps against the list's length. The lengths are counted from
the tuples below, never typed, and `tests/test_federal_frameworks.py` pins them.

`FEDRAMP_REV5_MODERATE` is every control and control enhancement on the
"Moderate Baseline" sheet of FedRAMP's Security Controls Baseline workbook,
read on 2026-12-20 from
https://www.fedramp.gov/legacy/assets/LEGACY%20FedRAMP_Security_Controls_Baseline.xlsx
(also in github.com/FedRAMP/docs-legacy at commit
24c853acbdf9a864bd5a82d1716360c4748c4783; both copies SHA-256
aff2fa5eebd556ebed2a6d9eb562554967870780e9b3f85234ae1aabffe8156b). Its cover
sheet carries FedRAMP's legacy notice of 23 June 2026: the workbook is being
replaced by the FedRAMP Consolidated Rules for 2026 (CR26). Ids are written as
NIST writes them, `AC-17(1)`, where the workbook prints `AC-17 (1)`.

CR26 lists Rev5 baselines by certification class, not impact level, in rule
FRC-CSF-BSL of `fedramp-consolidated-rules.json` (version 33, 2026-12-03,
github.com/FedRAMP/rules at commit 43e916b3ad2c2a82b1bc682df894ec10de25f195).
Its Class C list is this one without `FEDRAMP_REV5_CLASS_C_OMITS`; FedRAMP says
a class is not a one-for-one replacement for Moderate.

`NIST_SP_800_171_R2` is every security requirement of chapter 3 of NIST SP
800-171 Revision 2, February 2020 (includes updates as of January 28, 2021),
read on 2026-12-20 from
https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r2.pdf
(SHA-256 298bdbfcf6a4890a564b225c893230a0b32b2e69e3b98dd898aaeb1d544c5e12).
NIST withdrew it on 14 May 2024 for Revision 3; CMMC Level 2 and DFARS
252.204-7012 still name Revision 2 (`frameworks._NIST_800_171_SOURCE` cites
where), and 32 CFR 170.4 counts its 110 requirements.
"""

from __future__ import annotations

FEDRAMP_REV5_MODERATE: tuple[str, ...] = (
    "AC-1", "AC-2", "AC-2(1)", "AC-2(2)", "AC-2(3)", "AC-2(4)", "AC-2(5)", "AC-2(7)", "AC-2(9)",
    "AC-2(12)", "AC-2(13)", "AC-3", "AC-4", "AC-4(21)", "AC-5", "AC-6", "AC-6(1)", "AC-6(2)",
    "AC-6(5)", "AC-6(7)", "AC-6(9)", "AC-6(10)", "AC-7", "AC-8", "AC-11", "AC-11(1)", "AC-12", "AC-14",
    "AC-17", "AC-17(1)", "AC-17(2)", "AC-17(3)", "AC-17(4)", "AC-18", "AC-18(1)", "AC-18(3)", "AC-19",
    "AC-19(5)", "AC-20", "AC-20(1)", "AC-20(2)", "AC-21", "AC-22",
    "AT-1", "AT-2", "AT-2(2)", "AT-2(3)", "AT-3", "AT-4",
    "AU-1", "AU-2", "AU-3", "AU-3(1)", "AU-4", "AU-5", "AU-6", "AU-6(1)", "AU-6(3)", "AU-7", "AU-7(1)",
    "AU-8", "AU-9", "AU-9(4)", "AU-11", "AU-12",
    "CA-1", "CA-2", "CA-2(1)", "CA-2(3)", "CA-3", "CA-5", "CA-6", "CA-7", "CA-7(1)", "CA-7(4)", "CA-8",
    "CA-8(1)", "CA-8(2)", "CA-9",
    "CM-1", "CM-2", "CM-2(2)", "CM-2(3)", "CM-2(7)", "CM-3", "CM-3(2)", "CM-3(4)", "CM-4", "CM-4(2)",
    "CM-5", "CM-5(1)", "CM-5(5)", "CM-6", "CM-6(1)", "CM-7", "CM-7(1)", "CM-7(2)", "CM-7(5)", "CM-8",
    "CM-8(1)", "CM-8(3)", "CM-9", "CM-10", "CM-11", "CM-12", "CM-12(1)",
    "CP-1", "CP-2", "CP-2(1)", "CP-2(3)", "CP-2(8)", "CP-3", "CP-4", "CP-4(1)", "CP-6", "CP-6(1)",
    "CP-6(3)", "CP-7", "CP-7(1)", "CP-7(2)", "CP-7(3)", "CP-8", "CP-8(1)", "CP-8(2)", "CP-9",
    "CP-9(1)", "CP-9(8)", "CP-10", "CP-10(2)",
    "IA-1", "IA-2", "IA-2(1)", "IA-2(2)", "IA-2(5)", "IA-2(6)", "IA-2(8)", "IA-2(12)", "IA-3", "IA-4",
    "IA-4(4)", "IA-5", "IA-5(1)", "IA-5(2)", "IA-5(6)", "IA-5(7)", "IA-6", "IA-7", "IA-8", "IA-8(1)",
    "IA-8(2)", "IA-8(4)", "IA-11", "IA-12", "IA-12(2)", "IA-12(3)", "IA-12(5)",
    "IR-1", "IR-2", "IR-3", "IR-3(2)", "IR-4", "IR-4(1)", "IR-5", "IR-6", "IR-6(1)", "IR-6(3)", "IR-7",
    "IR-7(1)", "IR-8", "IR-9", "IR-9(2)", "IR-9(3)", "IR-9(4)",
    "MA-1", "MA-2", "MA-3", "MA-3(1)", "MA-3(2)", "MA-3(3)", "MA-4", "MA-5", "MA-5(1)", "MA-6",
    "MP-1", "MP-2", "MP-3", "MP-4", "MP-5", "MP-6", "MP-7",
    "PE-1", "PE-2", "PE-3", "PE-4", "PE-5", "PE-6", "PE-6(1)", "PE-8", "PE-9", "PE-10", "PE-11",
    "PE-12", "PE-13", "PE-13(1)", "PE-13(2)", "PE-14", "PE-15", "PE-16", "PE-17",
    "PL-1", "PL-2", "PL-4", "PL-4(1)", "PL-8", "PL-10", "PL-11",
    "PS-1", "PS-2", "PS-3", "PS-3(3)", "PS-4", "PS-5", "PS-6", "PS-7", "PS-8", "PS-9",
    "RA-1", "RA-2", "RA-3", "RA-3(1)", "RA-5", "RA-5(2)", "RA-5(3)", "RA-5(5)", "RA-5(11)", "RA-7",
    "RA-9",
    "SA-1", "SA-2", "SA-3", "SA-4", "SA-4(1)", "SA-4(2)", "SA-4(9)", "SA-4(10)", "SA-5", "SA-8",
    "SA-9", "SA-9(1)", "SA-9(2)", "SA-9(5)", "SA-10", "SA-11", "SA-11(1)", "SA-11(2)", "SA-15",
    "SA-15(3)", "SA-22",
    "SC-1", "SC-2", "SC-4", "SC-5", "SC-7", "SC-7(3)", "SC-7(4)", "SC-7(5)", "SC-7(7)", "SC-7(8)",
    "SC-7(12)", "SC-7(18)", "SC-8", "SC-8(1)", "SC-10", "SC-12", "SC-13", "SC-15", "SC-17", "SC-18",
    "SC-20", "SC-21", "SC-22", "SC-23", "SC-28", "SC-28(1)", "SC-39", "SC-45", "SC-45(1)",
    "SI-1", "SI-2", "SI-2(2)", "SI-2(3)", "SI-3", "SI-4", "SI-4(1)", "SI-4(2)", "SI-4(4)", "SI-4(5)",
    "SI-4(16)", "SI-4(18)", "SI-4(23)", "SI-5", "SI-6", "SI-7", "SI-7(1)", "SI-7(7)", "SI-8",
    "SI-8(2)", "SI-10", "SI-11", "SI-12", "SI-16",
    "SR-1", "SR-2", "SR-2(1)", "SR-3", "SR-5", "SR-6", "SR-8", "SR-10", "SR-11", "SR-11(1)",
    "SR-11(2)", "SR-12",
)

#: In the Moderate sheet, not in CR26's Rev5 Class C list (FRC-CSF-BSL, class c).
FEDRAMP_REV5_CLASS_C_OMITS: tuple[str, ...] = ("CA-5",)

NIST_SP_800_171_R2: tuple[str, ...] = (
    "3.1.1", "3.1.2", "3.1.3", "3.1.4", "3.1.5", "3.1.6", "3.1.7", "3.1.8", "3.1.9", "3.1.10",
    "3.1.11", "3.1.12", "3.1.13", "3.1.14", "3.1.15", "3.1.16", "3.1.17", "3.1.18", "3.1.19", "3.1.20",
    "3.1.21", "3.1.22",
    "3.2.1", "3.2.2", "3.2.3",
    "3.3.1", "3.3.2", "3.3.3", "3.3.4", "3.3.5", "3.3.6", "3.3.7", "3.3.8", "3.3.9",
    "3.4.1", "3.4.2", "3.4.3", "3.4.4", "3.4.5", "3.4.6", "3.4.7", "3.4.8", "3.4.9",
    "3.5.1", "3.5.2", "3.5.3", "3.5.4", "3.5.5", "3.5.6", "3.5.7", "3.5.8", "3.5.9", "3.5.10",
    "3.5.11",
    "3.6.1", "3.6.2", "3.6.3",
    "3.7.1", "3.7.2", "3.7.3", "3.7.4", "3.7.5", "3.7.6",
    "3.8.1", "3.8.2", "3.8.3", "3.8.4", "3.8.5", "3.8.6", "3.8.7", "3.8.8", "3.8.9",
    "3.9.1", "3.9.2",
    "3.10.1", "3.10.2", "3.10.3", "3.10.4", "3.10.5", "3.10.6",
    "3.11.1", "3.11.2", "3.11.3",
    "3.12.1", "3.12.2", "3.12.3", "3.12.4",
    "3.13.1", "3.13.2", "3.13.3", "3.13.4", "3.13.5", "3.13.6", "3.13.7", "3.13.8", "3.13.9",
    "3.13.10", "3.13.11", "3.13.12", "3.13.13", "3.13.14", "3.13.15", "3.13.16",
    "3.14.1", "3.14.2", "3.14.3", "3.14.4", "3.14.5", "3.14.6", "3.14.7",
)

__all__ = ["FEDRAMP_REV5_CLASS_C_OMITS", "FEDRAMP_REV5_MODERATE", "NIST_SP_800_171_R2"]
