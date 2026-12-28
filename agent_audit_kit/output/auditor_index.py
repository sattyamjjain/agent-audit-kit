"""The auditor index of an evidence bundle: the bundle sorted by what an auditor asks for.

NSA's MCP guidance (U/OO/6030316-26), the Five Eyes guidance on adopting agentic
AI and CERT-In's AI Security Auditing Guidelines (CISG-2026-04) each ask an
organisation for the same five records: an inventory of agents, tools and
servers; evidence of least privilege; human-approval gates; a log of each tool
call; and change control. `aak evidence create` already files the raw material
for most of them, one report per command. This module writes `auditor-index.md`,
which says, for each record, which files of this bundle bear on it, what the
scan found under the rules that read it, what no file can show, and which layer
at run time holds the rest. `summary` is the same thing in a few numbers for the
manifest's `auditorIndex`.

The page cites the three documents by page or section number and never quotes
them: CERT-In's guidelines carry no licence, and its site allows reproduction
only with permission, so a control is named in AAK's own words.

Nothing here reads a file or a clock: the page is a function of the scan result
and the bundle's member names, so two bundles of one tree under one
`SOURCE_DATE_EPOCH` hold the same bytes. The five rule lists are also what the
CERT-In framework's s.9.7 rows map (`output/frameworks.py`), so the index and
`aak scan --compliance cert-in-ai-audit-2026` cannot disagree about a rule.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_audit_kit.models import Finding, ScanResult

__all__ = [
    "APPROVAL_GATE_RULES",
    "ARTEFACTS",
    "CHANGE_CONTROL_RULES",
    "INDEX_NAME",
    "INVENTORY_RULES",
    "LEAST_PRIVILEGE_RULES",
    "TOOL_CALL_LOG_RULES",
    "Artefact",
    "BundleFile",
    "render",
    "summary",
]

#: The member's name in the bundle.
INDEX_NAME = "auditor-index.md"

#: Rules that judge configured servers, hosts and packages against an approved list.
INVENTORY_RULES: tuple[str, ...] = (
    "AAK-ORGPOLICY-HOST-DENIED-001", "AAK-ORGPOLICY-HOST-UNAPPROVED-001",
    "AAK-ORGPOLICY-PACKAGE-DENIED-001", "AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001",
    "AAK-ORGPOLICY-SERVER-DENIED-001", "AAK-ORGPOLICY-SERVER-UNAPPROVED-001",
    "AAK-TRUST-001", "AAK-TRUST-007",
)

#: Rules that read a grant broader than a task needs, or one that passes on unasked.
LEAST_PRIVILEGE_RULES: tuple[str, ...] = (
    "AAK-AGENT-SHARED-RES-AUTHZ-001", "AAK-AGENT-TRUST-002", "AAK-AST03-001", "AAK-AST03-002",
    "AAK-CODEX-002", "AAK-CODEX-003", "AAK-HOOK-006", "AAK-MCP-010", "AAK-OAUTH-003",
    "AAK-OAUTH-SCOPE-001", "AAK-ROUTINE-001", "AAK-TRUST-003", "AAK-TRUST-004", "AAK-TRUST-006",
    "AAK-TRUST-010",
)

#: Rules that read whether an action runs without a person approving it.
APPROVAL_GATE_RULES: tuple[str, ...] = (
    "AAK-AGENT-TRUST-001", "AAK-AGENT-TRUST-003", "AAK-AGENT-TRUST-012", "AAK-APPROVAL-PARSER-DESYNC-001",
    "AAK-CODEX-001", "AAK-GHA-PUBLISH-GATE-001", "AAK-HOOK-FAILOPEN-001", "AAK-MCP-ELICIT-003",
    "AAK-MCP-META-002", "AAK-MCP-REQUESTSTATE-001", "AAK-PERM-ASK-BYPASS-001", "AAK-PERM-AUTOAPPROVE-001",
    "AAK-PERM-AUTOAPPROVE-002", "AAK-TRUST-011",
)

#: Rules that read whether tool calls are logged, and whether a log can be forged.
TOOL_CALL_LOG_RULES: tuple[str, ...] = (
    "AAK-LOGINJ-001", "AAK-MCP-AUDIT-001", "AAK-MCP-AUDIT-002", "AAK-ROUTINE-003", "AAK-TELEMETRY-OFF-001",
)

#: Rules that read whether what runs is pinned, so that a change shows up as one.
CHANGE_CONTROL_RULES: tuple[str, ...] = (
    "AAK-AST02-001", "AAK-GHA-IMMUTABLE-001", "AAK-MCP-005", "AAK-MCP-007", "AAK-MCP-CARD-003",
    "AAK-RUGPULL-001", "AAK-RUGPULL-002", "AAK-RUGPULL-003", "AAK-SKILL-INSTALL-UNPINNED-002",
    "AAK-SUPPLY-001", "AAK-SUPPLY-004",
)


@dataclass(frozen=True)
class BundleFile:
    """Bundle members that bear on a record: what they show, and what to say when none is here."""

    names: tuple[str, ...]
    shows: str
    when_absent: str = ""


@dataclass(frozen=True)
class Artefact:
    """One of the five records, as the index describes it."""

    key: str
    title: str
    asked_by: tuple[str, ...]
    files: tuple[BundleFile, ...]
    rules: tuple[str, ...]
    not_evidenced: tuple[str, ...]
    runtime: str
    elsewhere: str = ""


_SCAN_FILES = BundleFile(
    ("scan.json", "scan.sarif", "scan.html"),
    "each finding of the rules below, with its file, line and the setting it read",
)

ARTEFACTS: tuple[Artefact, ...] = (
    Artefact(
        key="inventory",
        title="Inventory of agents, tools and servers",
        asked_by=(
            "NSA MCP CSI p.13 (an inventory of deployed MCP agents and tools, with versions and patch "
            "history) and p.14 (scanning for unauthorised servers)",
            "Five Eyes p.15 (a trusted registry of agents) and p.18 (a registry of third-party "
            "components, and an allow list of tools and versions)",
            "CERT-In s.8.1 (AI system inventory), s.8.3 (AI bill of materials) and s.9.7 (an approved "
            "inventory of permitted connections)",
        ),
        files=(
            BundleFile(("sbom.cdx.json",), "the MCP server packages the project's MCP configs launch at an "
                       "exact npm version"),
            BundleFile(("aibom.cdx.json",), "those packages, plus a model family for each model-provider SDK "
                       "and each agent-platform SDK the root dependency files declare (inferred from the "
                       "dependency, not the model in use)"),
            BundleFile(("scan.json",), "every finding with the config file it was read from; "
                       "`agentSurfaceFiles` counts the agent files the scan read"),
            BundleFile(("manifest.json",), "its `scan.policy` names the org policy whose allow and deny "
                       "lists the AAK-ORGPOLICY-* rules judged each server, host and package against, or is null"),
        ),
        rules=INVENTORY_RULES,
        not_evidenced=(
            "Servers, tools and agents added at run time, discovered dynamically, or configured only on "
            "machines this scan did not read.",
            "A server reached by URL, launched without an exact version, or taken from a registry other "
            "than npm: the configs and scan.json name it, the SBOM does not list it.",
            "That the inventory is approved, unless an org policy with allow lists was in force.",
            "Datasets, risk tier, validation status and accountable owner, which CERT-In's AI bill of "
            "materials asks for (s.8.3).",
        ),
        runtime="the registry or MCP gateway that admits servers, and endpoint management that runs "
                "`aak discover` on each machine",
        elsewhere="`aak discover` and `aak scan --machine` list and scan every agent client config on one "
                  "machine (discover-v1), and `aak inventory merge` joins many machines' lists (fleet-v1). "
                  "Their output names hosts and users, so this bundle leaves it out.",
    ),
    Artefact(
        key="least-privilege",
        title="Least-privilege evidence",
        asked_by=(
            "NSA MCP CSI pp.10-12 (Design for boundaries; Constrain and sandbox tool execution)",
            "Five Eyes p.15 (identity management, minimum scope) and p.23 (privileges and authentication)",
            "CERT-In s.9.7 (least privilege, no inherited permissions) and s.9.9 (privilege containment, "
            "delegation boundaries)",
        ),
        files=(_SCAN_FILES,),
        rules=LEAST_PRIVILEGE_RULES,
        not_evidenced=(
            "The permissions the agent, its container or its cloud identity held while it ran.",
            "The scopes a provider granted to a token the files only name.",
            "That a deny rule or a sandbox stopped a call (operating effectiveness).",
        ),
        runtime="the agent host's sandbox and permission settings as deployed, a policy enforcement point "
                "in the call path (an MCP gateway, or a permission layer such as agent-airlock), and the "
                "identity provider's or cloud IAM's records",
    ),
    Artefact(
        key="approval-gates",
        title="Human-approval gates",
        asked_by=(
            "NSA MCP CSI p.5 (raised as a concern: approvals not codified, no re-approval when a trusted "
            "server changes; none of its recommendations asks for a gate)",
            "Five Eyes pp.14-15 (human control points, approval for decisions) and p.22 (no high-impact "
            "action without prior approval)",
            "CERT-In s.8.8 (approval gates, manual override) and s.9.7 (approval gates for consequential "
            "actions)",
        ),
        files=(_SCAN_FILES,),
        rules=APPROVAL_GATE_RULES,
        not_evidenced=(
            "That a person approved, or refused, any action at run time.",
            "That a gate cannot be bypassed through another interface, API or workflow, which takes "
            "testing (CERT-In s.10.4).",
        ),
        runtime="the agent host's approval records and session transcripts, the decision log of a policy "
                "enforcement point, and the CI system's review log for an environment gate",
    ),
    Artefact(
        key="tool-call-logs",
        title="Per-tool-call logs",
        asked_by=(
            "NSA MCP CSI p.7 (raised as a concern) and p.13 (Instrument for logging and detection: log "
            "every tool and model invocation)",
            "Five Eyes p.18 (log agent tool usage) and p.21 (monitoring and auditing, tool calls included)",
            "CERT-In s.8.6 (log retention), s.9.7 (tool calls logged and protected from change) and s.9.9 "
            "(action traceability)",
        ),
        files=(_SCAN_FILES,),
        rules=TOOL_CALL_LOG_RULES,
        not_evidenced=(
            "That any tool call was logged, or that a log is complete, retained, time-synchronised or "
            "protected from change.",
            "A scan writes no tool-call log of its own.",
        ),
        runtime="the agent host's own audit log, the call log of an MCP gateway or proxy (`aak proxy` "
                "writes one for a server it relays, without argument values unless `--log-bodies`), and "
                "the SIEM that keeps them",
    ),
    Artefact(
        key="change-control",
        title="Change control",
        asked_by=(
            "NSA MCP CSI p.13 (versioning and patch history) and p.14 (servers outside approved change "
            "control; differential reports)",
            "Five Eyes p.17 (versioning and rollback), p.18 (an allow list of tools and versions) and "
            "p.19 (progressive deployment)",
            "CERT-In s.5.6 (reassessment before a material change), s.9.7 (new connections assessed "
            "before production use), s.10.3.1 (version control) and s.10.4 (re-testing after a material "
            "change)",
        ),
        files=(
            BundleFile(("manifest.json",), "the git commit and whether the tree differed from it, the rule "
                       "bundle's SHA-256, and every file's SHA-256"),
            BundleFile(("pins/tool-pins.json", "pins/verify.json"), "the tool definitions pinned at approval "
                       "and what changed since (`aak pin`, `aak verify`)",
                       "no pin file in the project, so no tool definition was pinned (`aak pin` writes one)"),
            BundleFile(("manifest.json.sigstore.json",), "the Sigstore signature over manifest.json",
                       "not signed (`aak evidence create --sign` signs the manifest)"),
            BundleFile(("scan.sarif",), "`aak diff` compares two bundles' SARIF and lists the findings a "
                       "change added or removed"),
        ),
        rules=CHANGE_CONTROL_RULES,
        not_evidenced=(
            "Who approved a change, and whether it was reviewed before it shipped.",
            "That the deployed configuration is this commit.",
            "The tool definitions a remote server serves at run time: `aak verify --live` reads them, "
            "opt-in and over the network.",
        ),
        runtime="the change-management system (pull-request review, branch protection, tickets), "
                "deployment records, and a scheduled `aak verify --live`",
    ),
)

_GUIDANCE = (
    "NSA MCP CSI: Model Context Protocol (MCP): Security Design Considerations for AI-Driven "
    "Automation, U/OO/6030316-26, May 2026 Ver. 1.0",
    "Five Eyes: Careful adoption of agentic AI services (ASD's ACSC, CISA, NSA, the Canadian Centre for "
    "Cyber Security, NCSC-NZ and NCSC-UK), April 2026",
    "CERT-In: Artificial Intelligence (AI) Security Auditing Guidelines v1.0, CISG-2026-04, "
    "4 November 2026",
)

_LIMITS = (
    "Every row is evidence of what the scanned files configure. It is not evidence that a control "
    "operated: CERT-In s.7.5 asks for more than design documents before a control is called effective.",
    "None found means the listed rules found nothing in the files the scan read. It does not show that "
    "the control is in place.",
    "A scan sets no risk tier (CERT-In s.5); some findings describe what an agent can do, which is one "
    "input to a tier.",
    "This index and the framework reports map findings to guidance. A mapping is not an audit opinion, "
    "and none of these documents' authors reviewed it.",
)


def _counts(findings: Iterable[Finding], rules: Collection[str]) -> Counter[str]:
    return Counter(f.rule_id for f in findings if f.rule_id in rules)


def _present(spec: BundleFile, members: Collection[str]) -> list[str]:
    return [name for name in spec.names if name in members]


def _judged(result: ScanResult) -> frozenset[str] | None:
    # Imported here: `output.frameworks`, which `assessment` reads, imports this module's rule lists.
    from agent_audit_kit.output.assessment import judged_rules

    return judged_rules(result)


def _assessed(rules: Collection[str], open_: Counter[str], accepted: Counter[str],
              judged: Collection[str] | None) -> bool:
    """Whether the scan could judge the record: a rule reported, or had a file to read."""
    return bool(open_ or accepted) or judged is None or any(rule in judged for rule in rules)


def _finding_line(open_: Counter[str], accepted: Counter[str], assessed: bool) -> str:
    if not assessed:
        return ("Findings in this scan from those rules: not assessed. None of them had a file to read, so "
                "the absence of a finding says nothing about the record.")
    if not open_:
        head = "none open"
    else:
        per_rule = ", ".join(f"{rule}: {n}" for rule, n in sorted(open_.items()))
        head = f"{sum(open_.values())} open ({per_rule})"
    tail = f"{sum(accepted.values())} accepted by a waiver, comment or baseline" if accepted else "none accepted"
    return f"Findings in this scan from those rules: {head}; {tail} (scan.json lists each)."


def _file_lines(artefact: Artefact, members: Collection[str]) -> list[str]:
    lines = ["Files in this bundle:", ""]
    for spec in artefact.files:
        present = _present(spec, members)
        if present:
            lines.append(f"- {', '.join(present)}: {spec.shows}.")
        elif spec.when_absent:
            lines.append(f"- {', '.join(spec.names)}: {spec.when_absent}.")
    return lines + [""]


def _rule_lines(artefact: Artefact) -> list[str]:
    from agent_audit_kit.rules.builtin import RULES

    lines = ["Rules that read it:", ""]
    lines.extend(f"- {rule}: {RULES[rule].title}" for rule in sorted(artefact.rules))
    return lines + [""]


def _policy_line(result: ScanResult) -> list[str]:
    """Whether an approved list existed: an inventory is approved only against one."""
    if not result.policy:
        return ["Approved list: the scan ran under no org policy, so no server, host or package was judged "
                "against an allow list.", ""]
    name = result.policy.get("name") or "unnamed"
    digest = (result.policy.get("sha256") or "")[:12]
    return [f"Approved list: the scan ran under the org policy `{name}` (sha256 {digest}...); its allow and "
            "deny lists, where it sets them, are what the AAK-ORGPOLICY-* rules judged.", ""]


def _section(number: int, artefact: Artefact, result: ScanResult, members: Collection[str],
             judged: Collection[str] | None) -> list[str]:
    lines = [f"## {number}. {artefact.title}", "", "Asked for by:", ""]
    lines.extend(f"- {where}" for where in artefact.asked_by)
    lines.append("")
    lines.extend(_file_lines(artefact, members))
    lines.extend(_rule_lines(artefact))
    rules = frozenset(artefact.rules)
    open_, accepted = _counts(result.findings, rules), _counts(result.suppressed, rules)
    lines += [_finding_line(open_, accepted, _assessed(rules, open_, accepted, judged)), ""]
    if artefact.key == "inventory":
        lines.extend(_policy_line(result))
    if artefact.elsewhere:
        lines += [f"Outside this bundle: {artefact.elsewhere}", ""]
    lines += ["What no file here can show:", ""]
    lines.extend(f"- {gap}" for gap in artefact.not_evidenced)
    lines += ["", f"Held at run time by: {artefact.runtime}.", ""]
    return lines


def render(result: ScanResult, members: Collection[str], aak_version: str) -> str:
    """`auditor-index.md` for a bundle holding `members`, from the bundle's settled scan.

    Args:
        result: the scan after suppressions and the advisory tier, as the bundle's reports show it.
        members: every member name the bundle will hold, manifest.json and the signature included.
        aak_version: the release writing the bundle.
    """
    lines = [
        "# Auditor index", "",
        f"Written by AgentAuditKit {aak_version}. This page sorts the bundle by the five records that "
        "NSA's MCP guidance, the Five Eyes agentic AI guidance and CERT-In's AI security auditing "
        "guidelines each ask an organisation to keep. For each it says which files here bear on it, what "
        "the scan found, what no file can show, and which layer at run time holds the rest.", "",
        "The guidance is cited by page or section number, never quoted; read the clause in the document:", "",
    ]
    lines.extend(f"- {doc}" for doc in _GUIDANCE)
    lines += ["", "Read every row with these limits:", ""]
    lines.extend(f"- {limit}" for limit in _LIMITS)
    lines.append("")
    judged = _judged(result)
    for number, artefact in enumerate(ARTEFACTS, start=1):
        lines.extend(_section(number, artefact, result, members, judged))
    lines += [
        "## Checking this bundle", "",
        "`aak evidence verify <bundle>` checks every file against manifest.json; with "
        "`--signature --signer-identity ID --signer-issuer URL` it also checks who signed the manifest. "
        "frameworks/cert-in-ai-audit-2026.txt, when filed, maps the same rules to CERT-In's clauses.", "",
    ]
    return "\n".join(lines)


def summary(result: ScanResult, members: Collection[str]) -> dict[str, Any]:
    """The manifest's `auditorIndex`: the page's path and, per record, its files, finding counts
    and whether the scan could judge it."""
    artefacts: dict[str, Any] = {}
    judged = _judged(result)
    for artefact in ARTEFACTS:
        rules = frozenset(artefact.rules)
        open_, accepted = _counts(result.findings, rules), _counts(result.suppressed, rules)
        artefacts[artefact.key] = {
            "files": sorted(name for spec in artefact.files for name in _present(spec, members)),
            "rules": len(rules),
            "assessed": _assessed(rules, open_, accepted, judged),
            "openFindings": sum(open_.values()),
            "suppressed": sum(accepted.values()),
        }
    return {"path": INDEX_NAME, "artefacts": artefacts}
