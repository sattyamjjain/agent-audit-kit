from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from agent_audit_kit.redaction import redact_evidence, redact_related_locations

# `Finding`, `ScanResult`, `Severity` and `Category` are also part of the
# package's public API (`agent_audit_kit.__all__`, docs/reference/python-api.md):
# within a minor series no field or member is removed or renamed, and a new
# field arrives with a default (tests/test_public_api.py pins the field names).
__all__ = [
    "Severity",
    "Category",
    "Finding",
    "ScanResult",
    "Suppression",
    "Notice",
    "SCHEMA_VERSION",
    "INCOMPLETE_RULE_IDS",
    "LIVE_INCOMPLETE_RULE_ID",
]


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def numeric(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[self.value]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric() >= other.numeric()

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric() > other.numeric()

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric() <= other.numeric()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric() < other.numeric()


class Category(Enum):
    MCP_CONFIG = "mcp-config"
    HOOK_INJECTION = "hook-injection"
    TRUST_BOUNDARY = "trust-boundary"
    SECRET_EXPOSURE = "secret-exposure"
    SUPPLY_CHAIN = "supply-chain"
    AGENT_CONFIG = "agent-config"
    TOOL_POISONING = "tool-poisoning"
    TAINT_ANALYSIS = "taint-analysis"
    TRANSPORT_SECURITY = "transport-security"
    A2A_PROTOCOL = "a2a-protocol"
    LEGAL_COMPLIANCE = "legal-compliance"
    MCP_SERVER_CARD = "mcp-server-card"
    COMPOSITION = "composition"
    AGENTIC_SKILL = "agentic-skill"


# Schema versioning — bump when new reference fields land on Finding /
# RuleDefinition. Consumers (SARIF, rules.json, PR-summary) read this so
# they can gracefully ignore unknown fields from newer scanners.
#
# 2: added `incident_references` + `aicm_references` (v0.3.2).
# 3: added `owasp_ast_references` (v0.3.85).
# 4: added `atlas_references`, `owasp_llm_references`, `cosai_mcp_references`,
#    `nist_ai_600_1_references` and `maestro_references`, and on rules
#    `reference_provenance` (`rules/taxonomy_map.py`). A reader written for 3
#    ignores the new keys; docs/rule-schema.md lists every version's fields.
SCHEMA_VERSION = 4


@dataclass(frozen=True)
class Suppression:
    """Why a finding is not reported as open (`agent_audit_kit.suppression`).

    ``kind`` is the mechanism: ``inline`` (an `aak-ignore` comment), ``waiver``
    (an entry under `waivers` in `.agent-audit-kit.yml`) or ``baseline`` (the
    finding is in the file `--baseline` names). ``status`` is ``accepted`` for a
    suppressed finding and ``rejected`` for one whose waiver expired, which is
    reported again. ``source`` says where the decision is written:
    ``server.py:41``, ``.agent-audit-kit.yml waivers[2]`` or the baseline's path.
    ``path`` and ``line`` locate an inline comment; the waiver fields are empty
    for the other kinds.
    """

    kind: str
    status: str
    justification: str
    source: str
    owner: str = ""
    expires: str = ""
    ticket: str = ""
    path: str = ""
    line: int | None = None


@dataclass(frozen=True)
class Notice:
    """Something about the suppressions themselves, as distinct from a finding.

    ``kind`` is one of ``inline-invalid``, ``inline-content-rule``,
    ``waiver-expired``, ``waiver-expiring``, ``waiver-long``, ``waiver-unused``
    ``baseline-stale`` and ``baseline-no-reason`` (findings the baseline accepted
    from entries with no `reason`), or ``custom-rule-cap`` when a custom rule stopped at
    a cap (`custom_rules.evaluate`), or ``config-loosened`` when a `--diff` change
    loosens the scan's own config (`commands._config_change`). A notice gates nothing; the reports print
    it, JSON lists it under ``notices`` and SARIF as a tool configuration
    notification.
    """

    kind: str
    message: str
    path: str = ""
    line: int | None = None

    @property
    def level(self) -> str:
        """``warning`` when a suppression the user wrote is not doing what it
        says (a malformed or refused comment, an expired waiver) or the change under
        review loosens the scan, else ``note``."""
        return "warning" if self.kind in WARNING_NOTICE_KINDS else "note"


#: Notice kinds printed as warnings; the rest are notes.
WARNING_NOTICE_KINDS: frozenset[str] = frozenset({
    "inline-invalid", "inline-content-rule", "waiver-expired", "config-loosened",
})


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    file_path: str
    line_number: int | None = None
    evidence: str = ""
    remediation: str = ""
    cve_references: list[str] = field(default_factory=list)
    owasp_mcp_references: list[str] = field(default_factory=list)
    owasp_agentic_references: list[str] = field(default_factory=list)
    adversa_references: list[str] = field(default_factory=list)
    # v0.3.2 additions (SCHEMA_VERSION 2):
    # Reference incidents that drove the rule. Use stable IDs of the
    # form `<VENDOR>-<DATE>` (e.g. `VERCEL-2026-04-19`, `OX-MCP-2026-04-15`).
    # Distinct from CVEs — covers disclosed incidents that never got a CVE.
    incident_references: list[str] = field(default_factory=list)
    # Control IDs from the CSA AI Controls Matrix (AICM) — used by the
    # `agent-audit-kit report --compliance aicm` output to group findings
    # by control. Empty for rules with no AICM mapping yet.
    aicm_references: list[str] = field(default_factory=list)
    # v0.3.85 (SCHEMA_VERSION 3): OWASP Agentic Skills Top 10 (AST01-AST10) ids.
    # Its own list rather than a reuse of owasp_agentic_references, because AST10
    # is a different taxonomy over a different layer -- MCP is how the model talks
    # to tools, AST10 is what those tools do -- and folding them together would
    # make both coverage numbers wrong.
    owasp_ast_references: list[str] = field(default_factory=list)
    # v0.3.73 additions (SCHEMA_VERSION 3): other artifacts that, together with
    # file_path, constitute the finding — e.g. the individual skills whose
    # capability union AAK-AGENT-COMPOSE-001 flags. Each entry is
    # {"file_path": str, "line_number": int | None, "message": str}. Emitted as
    # SARIF `relatedLocations` so a code-scanning UI can navigate to each
    # contributing artifact.
    related_locations: list[dict] = field(default_factory=list)
    # Set by `agent_audit_kit.suppression` after the scan: an accepted
    # suppression on a finding moved to `ScanResult.suppressed`, or a rejected
    # one (an expired waiver) on a finding still reported. None otherwise.
    suppression: Suppression | None = None
    # SCHEMA_VERSION 4: MITRE ATLAS technique ids (`AML.T0051`), OWASP Top 10 for
    # LLM Applications 2025 ids (`LLM01:2025`), CoSAI MCP threat ids (`MCP-T1`),
    # NIST AI 600-1 risks (`NIST-600-1-09`, AAK's labels for the document's
    # positions) and CSA MAESTRO layers (`MAESTRO-L4`). The tables are in
    # `output/taxonomies.py`; which rule carries which, and whether a person
    # reviewed it, is `rules/taxonomy_map.py`. Last, so positional construction
    # written for 3 keeps working.
    atlas_references: list[str] = field(default_factory=list)
    owasp_llm_references: list[str] = field(default_factory=list)
    cosai_mcp_references: list[str] = field(default_factory=list)
    nist_ai_600_1_references: list[str] = field(default_factory=list)
    maestro_references: list[str] = field(default_factory=list)
    # The registry's severity when an org policy's or the repository's
    # `severity-overrides` changed `severity` (`policy.overrides`); None
    # otherwise. Last, so positional construction is not moved by it.
    original_severity: Severity | None = None
    # Set only when the scanned tree holds a nested `.agent-audit-kit.yml`
    # (`config_tree.ConfigTree.attribute`): the config that governs the finding's
    # file (the nearest above it, else the root's), and the `owner` and
    # `business-unit` the nearest nested config naming them sets. JSON writes them
    # as `config`, `owner` and `businessUnit`, SARIF as `aakConfig`, `aakOwner` and
    # `aakBusinessUnit` in the result's property bag.
    config: str | None = None
    owner: str | None = None
    business_unit: str | None = None

    def __setattr__(self, name: str, value: object) -> None:
        """Redact credentials from evidence whenever it is set.

        Every formatter repeats ``evidence`` and each related location's
        ``message``: console, JSON, SARIF (so GitHub code-scanning alerts),
        PR summaries, notification webhooks and private advisories. Scanners
        quote what they matched, and what they matched can hold a token, so
        the value is redacted here, the one place every finding passes
        through, including findings built outside ``make_finding`` and
        evidence edited after the fact (``scan --verify-secrets`` appends to
        it). See :mod:`agent_audit_kit.redaction` for what is masked.
        """
        if name == "evidence" and isinstance(value, str):
            value = redact_evidence(value)
        elif name == "related_locations" and isinstance(value, list):
            value = redact_related_locations(value)
        object.__setattr__(self, name, value)


# The engine files this rule when a scanner raises. It is referenced by the
# engine, the models, every formatter and the CLI exit path, so it lives here
# rather than being spelled out as a literal in five places.
SCANNER_FAIL_RULE_ID = "AAK-INTERNAL-SCANNER-FAIL"

# `scan --llm-scan` files this for every tool it was asked to analyze and did
# not: no credential, a failed request, a refusal, a reply cut off before the
# verdict. It answers the same question as a crashed scanner (did the run cover
# what it was asked to cover?), so it is exempt from the same floors and makes
# the run INCOMPLETE the same way.
LLM_INCOMPLETE_RULE_ID = "AAK-LLM-002"
# `scan --live` files this for every configured server it contacted and could
# not list (a timeout, a crash, a protocol error, a cap): the same question again.
LIVE_INCOMPLETE_RULE_ID = "AAK-LIVE-002"
INCOMPLETE_RULE_IDS: frozenset[str] = frozenset(
    {SCANNER_FAIL_RULE_ID, LLM_INCOMPLETE_RULE_ID, LIVE_INCOMPLETE_RULE_ID}
)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    rules_evaluated: int = 0
    scan_duration_ms: float = 0.0
    score: int | None = None
    grade: str | None = None
    # Which offline data feed each feed-reading rule used, and when it was built
    # (`engine._data_feeds`): {"maliciousReleases": {"generatedAt", "source", "origin",
    # "entries", "ageDays", "stale"}, "knownVulnerabilities": {..., "severityFloor" when a
    # large feed was cut, "ageDays", "stale"}, ...}; `ageDays` is "6.1" or "unknown" and
    # `stale` "true" or "false" (`malicious_feed.feed_staleness`).
    data_feeds: dict[str, dict[str, str]] = field(default_factory=dict)
    # How many of the files the scanners read are agent surfaces (an MCP client
    # config, hook settings, a skill or plugin manifest, an instruction file, an
    # A2A card, an IDE task file: `surfaces.is_agent_surface`), outside
    # `ignore_paths`. 0 with nothing reported means the scan judged no agent
    # configuration, which `output.notices` says instead of an all-clear.
    agent_surface_files: int = 0
    # Findings an `aak-ignore` comment, a waiver or the baseline suppressed,
    # moved out of `findings` (so every count, score and gate reads only open
    # findings) by `agent_audit_kit.suppression.apply_suppressions`, each with
    # its `suppression` set. Reports that show them read this list.
    suppressed: list[Finding] = field(default_factory=list)
    # What the suppression step has to say about the suppressions themselves
    # (`Notice`): a malformed comment, an expired or unused waiver, stale
    # baseline entries.
    notices: list[Notice] = field(default_factory=list)
    # The baseline file the suppression step matched findings against, as
    # given; None without one. SARIF then gives every result a `baselineState`.
    baseline_file: str | None = None
    # Which analysis decided each language's code-flow rules (`engine.run_scan`,
    # from `scanners._taint.analysis_summary`): {"typescript": {"status":
    # "data-flow" | "pattern-fallback", "grammar": "tree-sitter-typescript 0.23.2"
    # or "", "candidateFiles": files holding a tool-registration call, "analysedFiles": those
    # the data-flow engine decided}}, every value a string. Last, so a caller
    # that builds a ScanResult by position is not moved by it.
    analysis: dict[str, dict[str, str]] = field(default_factory=dict)
    # What the scan read (`engine.run_scan`'s `scope`): "project", a directory and,
    # under `include_user_config`, the user's files; "machine" (`aak scan --machine`),
    # this user's and the machine-wide agent configs alone, every path absolute.
    scope: str = "project"
    # Findings of advisory-tier rules (`rules.tiers.ADVISORY`, posture checks that
    # fire on nearly every config) that a report dropped from `findings` because
    # `--include-advisory` was not given (`tiers.hide_advisory`), at any severity.
    # None of them is in a count, the score or a build gate; every report with room
    # for it says how many (an editor's diagnostics have none). 0 when none was hidden.
    advisory_hidden: int = 0
    # The org policy in force (`agent_audit_kit.policy`), None without one:
    # {"name", "source" (a path, or a URL without its query), "sha256", "clamps"
    # (how many settings its floor changed), "overrides" (how many findings a
    # severity override changed)}, every value a string. JSON writes it as the
    # top-level `policy`, SARIF in the run's property bag.
    policy: dict[str, str] | None = None
    # The directories below the root that hold a nested `.agent-audit-kit.yml`
    # (`config_tree`), sorted; empty without one. `aak scan --split-by-config`
    # writes one SARIF run for the root and one for each.
    config_scopes: list[str] = field(default_factory=list)
    # The rules in the run's rule set, and the scanner modules (dotted names) that
    # read at least one file outside `ignore_paths` (`engine.run_scan`). None on a
    # result built by hand. `output.assessment` reads them, so a framework report
    # does not call a control met when nothing its rules read was scanned.
    rules_run: frozenset[str] | None = None
    modules_read: frozenset[str] | None = None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.numeric()).severity

    def exceeds_threshold(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def findings_at_or_above(self, min_severity: Severity) -> list[Finding]:
        """Findings at or above ``min_severity``, plus any scanner failure.

        ``AAK-INTERNAL-SCANNER-FAIL`` is exempt from the floor. It is filed at
        INFO, which sits below the default floor of LOW, so a run in which four
        scanners died rendered an empty findings array, a 100/100 A and a SARIF
        file with zero results -- indistinguishable from a clean project
        (issue #743). The engine already exempts it from the active-rules
        filter; this is the same exemption for the reporting floor, and it is
        done here rather than by re-grading the rule so the severity keeps
        meaning "how bad is the finding" rather than "how loudly is it shown".
        AAK-LLM-002, a tool ``--llm-scan`` was asked to analyze and did not, and
        AAK-LIVE-002, a server ``--live`` could not list, are exempt for the same
        reason.
        """
        return [
            f for f in self.findings
            if f.severity >= min_severity or f.rule_id in INCOMPLETE_RULE_IDS
        ]

    @property
    def scanner_failures(self) -> list[Finding]:
        """Findings recording a scanner that did not finish every file: one that
        raised, or one file it refused (each refused file is a finding of its own)."""
        return [f for f in self.findings if f.rule_id == SCANNER_FAIL_RULE_ID]

    @property
    def failed_scanners(self) -> list[str]:
        """Each scanner behind `scanner_failures` once, in the order they failed.

        A scanner that refuses three files has three failures, so a count of
        failures is not a count of scanners. The name is read back from the
        evidence, which the engine starts `scanner='<name>' error=`.
        """
        names: dict[str, None] = {}
        for f in self.scanner_failures:
            evidence = f.evidence or ""
            if evidence.startswith("scanner=") and " error=" in evidence:
                names.setdefault(evidence[len("scanner="):evidence.index(" error=")].strip("'\""), None)
            else:
                names.setdefault("unknown", None)
        return list(names)

    @property
    def llm_gaps(self) -> list[Finding]:
        """Findings recording a tool that ``--llm-scan`` was asked to analyze and did not."""
        return [f for f in self.findings if f.rule_id == LLM_INCOMPLETE_RULE_ID]

    @property
    def live_gaps(self) -> list[Finding]:
        """Findings recording a server ``--live`` contacted and could not list."""
        return [f for f in self.findings if f.rule_id == LIVE_INCOMPLETE_RULE_ID]

    @property
    def incomplete(self) -> bool:
        """True when something this run was asked to evaluate was not evaluated."""
        return any(f.rule_id in INCOMPLETE_RULE_IDS for f in self.findings)
