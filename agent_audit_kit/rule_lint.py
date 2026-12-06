"""F4 — `aak rule lint`. Validates the RuleDefinition registry.

Invariants (v0.3.10 baseline; tighten over future releases):

    1. Every rule has a non-empty `remediation`.
    2. Every rule has a non-empty `description`.
    3. If the rule's title or description names a CVE
       (`CVE-NNNN-NNNNN`), `cve_references` must include that CVE.
    4. Internal sentinels (`AAK-INTERNAL-*`) are exempt from the
       CVE-presence check.
    5. Every rule has at least one of `owasp_mcp_references`,
       `owasp_agentic_references`, `incident_references`, or
       `aicm_references` (so the rule maps to at least one external
       framework). INFO and INTERNAL rules exempt, as is any rule named in
       `_FRAMEWORK_WAIVERS` together with the reason no framework applies.

Lint is intentionally additive — running `aak rule lint --ci` on the
existing 188-rule registry must pass cleanly today. New invariants
land alongside their cleanup PR.
"""
from __future__ import annotations

import re
from typing import Any

from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


# The OX and Prisma AIRS coverage-manifest entries were exempt here too until
# they left the registry: they described a data file and never fired.
_EXEMPT_PREFIXES_FOR_CVE: tuple[str, ...] = (
    "AAK-INTERNAL-",
)


_EXEMPT_PREFIXES_FOR_FRAMEWORK: tuple[str, ...] = (
    "AAK-INTERNAL-",
)

# Rules that detect a real defect no external framework names, each with the reason.
#
# Invariant 5 exists so a rule is never an island, but a rule that genuinely maps to
# nothing used to get an OWASP id anyway, and a borrowed id is worse than none: the
# 2026-10 OWASP remap found references that pointed at the wrong risk because some
# framework field had to be filled. A waiver here is reviewable; a guessed id is not.
_FRAMEWORK_WAIVERS: dict[str, str] = {
    "AAK-MCP-CONFIG-MALFORMED-001": (
        "a field one MCP client coerces and another drops is a parser differential; "
        "no OWASP MCP or Agentic entry names it, and AICM tags are not assigned here"
    ),
}


def _violations_for(rule_id: str, rule: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    remediation = (getattr(rule, "remediation", "") or "").strip()
    if not remediation:
        out.append({"rule_id": rule_id, "message": "missing remediation text"})

    description = (getattr(rule, "description", "") or "").strip()
    if not description:
        out.append({"rule_id": rule_id, "message": "missing description"})

    # CVE-presence invariant.
    if not rule_id.startswith(_EXEMPT_PREFIXES_FOR_CVE):
        named_cves = set(_CVE_RE.findall(description)) | set(
            _CVE_RE.findall(getattr(rule, "title", "") or "")
        )
        listed_cves = set(getattr(rule, "cve_references", []) or [])
        missing = named_cves - listed_cves
        if missing:
            out.append({
                "rule_id": rule_id,
                "message": (
                    "title/description names "
                    f"{sorted(missing)} but cve_references lacks them"
                ),
            })

    # External-framework invariant. LEGAL_COMPLIANCE rules cite
    # statutes in description text, not in our framework fields.
    if not rule_id.startswith(_EXEMPT_PREFIXES_FOR_FRAMEWORK) and rule_id not in _FRAMEWORK_WAIVERS:
        category = getattr(rule, "category", None)
        if (
            getattr(rule, "severity", Severity.INFO) != Severity.INFO
            and category != Category.LEGAL_COMPLIANCE
        ):
            # The schema-4 taxonomies count only when a person reviewed the
            # mapping: a derived MAESTRO layer or NIST risk comes from the
            # rule's category alone, so every rule has one and the check
            # would pass for all of them.
            provenance = getattr(rule, "reference_provenance", None) or {}
            has_any_external = any(
                getattr(rule, attr, None)
                for attr in (
                    "owasp_mcp_references",
                    "owasp_agentic_references",
                    "incident_references",
                    "aicm_references",
                    "cve_references",
                )
            ) or any(how == "reviewed" for how in provenance.values())
            if not has_any_external:
                out.append({
                    "rule_id": rule_id,
                    "message": "no external-framework reference (CVE / OWASP / AICM / incident)",
                })

    return out


def run_lint(
    *,
    rule_filter: str | None = None,
    incident_filter: str | None = None,
) -> list[dict[str, str]]:
    """Run rule-lint over the registry, return list of violations.

    Args:
        rule_filter: Lint only this rule_id.
        incident_filter: Lint only rules carrying this incident reference,
            matched case-insensitively against `RuleDefinition.incident_references`.
            `docs/roadmap/ox-mcp-2026-05-01-batch.md` documented this filter as
            the source-of-truth check for a disclosure batch, and told readers to
            grep by hand "until then". It had been absent for roughly forty
            releases.

    Returns:
        A list of violation dicts, each with `rule_id` and `message`.
    """
    out: list[dict[str, str]] = []
    wanted = incident_filter.casefold() if incident_filter else None
    for rid, rule in RULES.items():
        if rule_filter and rid != rule_filter:
            continue
        if wanted is not None:
            refs = [r.casefold() for r in getattr(rule, "incident_references", [])]
            if wanted not in refs:
                continue
        out.extend(_violations_for(rid, rule))
    return out


def rules_for_incident(incident: str) -> list[str]:
    """Rule ids carrying `incident` in their incident_references."""
    wanted = incident.casefold()
    return sorted(
        rid for rid, rule in RULES.items()
        if wanted in [r.casefold() for r in getattr(rule, "incident_references", [])]
    )


__all__ = ["run_lint", "rules_for_incident"]
