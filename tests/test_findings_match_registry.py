"""Every finding a scanner emits carries its registered rule's metadata.

`scanners/_helpers.make_finding(rule_id, ...)` builds a `Finding` from the rule
registry, so a scanner only says where a rule fired and why (`evidence`). Eight
scanners used to build `Finding(...)` by hand with their own titles,
descriptions and remediation, and every one of those copies had drifted from
`rules/builtin.py`:

- SARIF printed the registry title in the rule descriptor and the scanner's own
  title on each result, and the result fingerprint hashes that title.
- `docsgpt_transport_flip` and `gpt_researcher_transport_flip` still told users
  to set `deny_stdio_transport: true` after #597 rewrote the registry
  remediation to say that key is an AAK convention the MCP client ignores.
  `tests/test_transport_flip_remediation.py` checked the registry text and
  passed throughout, because nothing checked what the scanners emitted.

Two guards, because each alone leaves a gap: the static one cannot see a field
rewritten at runtime, and the runtime one only sees scanners whose fixtures
fire.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNERS = REPO_ROOT / "agent_audit_kit" / "scanners"
LIVE = REPO_ROOT / "agent_audit_kit" / "live"
FIXTURES = REPO_ROOT / "tests" / "fixtures"

# Fields a scanner takes from the registry and never sets itself.
REGISTRY_FIELDS = (
    "title",
    "description",
    "severity",
    "category",
    "remediation",
    "cve_references",
    "owasp_mcp_references",
    "owasp_agentic_references",
    "adversa_references",
    "incident_references",
    "aicm_references",
    "owasp_ast_references",
)

# A field that must differ from the registry goes through `dataclasses.replace`
# on a `make_finding` result, and only severity has a reason to so far.
SEVERITY_OVERRIDE_MODULES = {
    "taint_analysis.py": (
        "AAK-TAINT-005 is HIGH, the registry's level, for a caller's whole query and MEDIUM for a "
        "parameter built into a statement, which missed the 80% precision bar on a fresh sample"
    ),
    "git_config.py": (
        "AAK-GIT-CONFIG-EXEC-001 is CRITICAL in a nested repository or a git directory a "
        "gitdir: line names, which the tree planted, and HIGH in the project's own .git/config"
    ),
    "ide_task_rce.py": (
        "AAK-IDE-TASK-001 escalates HIGH -> CRITICAL when the auto-run command "
        "is a shell, interpreter or network fetch"
    ),
    "skill_poisoning.py": (
        "AAK-SKILL-001 is CRITICAL for a command in Claude Code's dynamic context injection, "
        "which runs when the skill is invoked with no permission prompt"
    ),
    "runtime_advisories.py": (
        "AAK-RUNTIME-ADV-001 and -003 take the severity of the advisory that "
        "decided them; a KEV entry is CRITICAL, the registry's level; -001 is LOW "
        "for an engines.node range that also admits a release carrying the fix; -004 is "
        "MEDIUM for uv set to trust another certificate store, and HIGH or MEDIUM "
        "for pnpm as the global virtual store is on or not"
    ),
    "database_default_creds.py": (
        "AAK-DB-DEFAULT-CRED-001 is CRITICAL, the registry's level, for a guessable "
        "superuser and HIGH for a guessable application user"
    ),
    "placeholder_key.py": (
        "AAK-AUTH-PLACEHOLDER-KEY-001 is CRITICAL, the registry's level, for a key whose name "
        "holds auth, admin, master or root, and HIGH for any other key or one in a compose file "
        "that publishes no port beyond loopback"
    ),
    "mcp_toolbox_authreq.py": (
        "AAK-MCP-TOOLBOX-AUTHREQ-001 is CRITICAL, the registry's level, where the project "
        "states an affected Toolbox release and HIGH where it states none"
    ),
    "gha_hardening.py": (
        "AAK-GHA-SECRET-DUMP-001 escalates HIGH -> CRITICAL when the workflow "
        "carries a published Gheist campaign marker"
    ),
    "known_vulns.py": (
        "AAK-KNOWN-VULN-001 takes the severity of the advisory that decided it "
        "(CRITICAL, the registry's level, from CVSS 9.0, and for any advisory CISA's KEV "
        "catalog lists), LOW for one its source rates LOW, and INFO for a range "
        "that admits affected and unaffected releases; AAK-KNOWN-VULN-003 takes the "
        "advisory's (CRITICAL for a KEV-listed one) when every release a launch can fetch is "
        "affected, and is MEDIUM, the registry's level, otherwise, LOW for an advisory rated LOW"
    ),
    "known_vulns_launch.py": (
        "AAK-KNOWN-VULN-002 takes the severity of the advisory that decided it "
        "(CRITICAL, the registry's level, from CVSS 9.0, and for any record CISA's KEV "
        "catalog lists), LOW for one its source rates LOW, and MEDIUM (LOW for that one) for "
        "a launch whose release could not be read"
    ),
    "trust_boundary.py": (
        "AAK-TRUST-009 is HIGH for the user's own Codex config, read under "
        "--include-user-config, where they may have set the provider on purpose"
    ),
    "codex_config.py": (
        "AAK-CODEX-001 and -002 are MEDIUM, and -003 LOW, one level below the registry, for the "
        "user's own Codex config and profile files, read under --include-user-config, where they "
        "may have chosen the setting"
    ),
    "settings_helpers.py": (
        "AAK-SETTINGS-HELPER-002 is HIGH and -001 INFO, one level below the registry, for the user's own "
        "Claude Code, Copilot and Codex settings, read under --include-user-config"
    ),
    "agent_permissions.py": (
        "AAK-PERM-AUTOAPPROVE-001 is MEDIUM and -002 LOW, one level below the registry, for a key current "
        "clients ignore in that file but an older release or a deprecated mode honours (VS Code's Local "
        "harness, the legacy Cursor CLI, Zed before v0.224.0, Amp before it stopped asking), and for the "
        "user's own settings, read under --include-user-config"
    ),
    "agent_server_noauth.py": (
        "AAK-AGENT-SERVER-NOAUTH-001 is MEDIUM for a Docker launch on 1.52.0 or a "
        "release it cannot read, whose port is published on loopback only"
    ),
    "agent_trust_surface.py": (
        "AAK-AGENT-TRUST-003 is MEDIUM for a permission mode of `auto` or `acceptEdits`, "
        "which approve some actions without a prompt short of the registry's HIGH bypass, and "
        "for a project or local Claude Code file's `defaultMode: bypassPermissions`, which "
        "Claude Code ignores there since v2.1.257"
    ),
    "startup_hooks.py": (
        "AAK-STARTUP-HOOK-CONFTEST-001 is MEDIUM when the environment goes to a file "
        "write rather than a network call, the registry's HIGH"
    ),
    "websocket_server.py": (
        "AAK-WEBSOCKET-SERVER-002 escalates HIGH -> CRITICAL when the file that builds the "
        "`ws` server also starts processes through child_process (the stdio bridge)"
    ),
    "skill_install_names.py": (
        "AAK-SKILL-INSTALL-MALICIOUS-001 is HIGH, below the registry's CRITICAL, for a command "
        "with no exact version when the feed lists only some releases of the package"
    ),
    "dns_rebind.py": (
        "AAK-HOST-GATE-001 is HIGH, below the registry's CRITICAL, when neither the file nor one "
        "beside it binds beyond loopback, where only a local process or a proxy can send the header"
    ),
    "mcp_middleware.py": (
        "AAK-AUTH-PREFIX-001 is HIGH, below the registry's CRITICAL, when no open route names an "
        "action and the file binds no address beyond loopback"
    ),
    "mcp_db_login_auth.py": (
        "AAK-MCP-DB-LOGIN-AUTH-001 is CRITICAL when a password-free pg_hba line is in the same project; "
        "AAK-PG-HBA-NOPASS-001 is HIGH for a loopback or local trust line and MEDIUM for peer and ident, "
        "CRITICAL beside a database-login server; AAK-MCP-AIDB-CVE-2026-141488-001 is MEDIUM with the "
        "endpoint turned off or no version stated"
    ),
    "agent_config.py": (
        "AAK-AGENT-001 to -006 are INFO on a scoped rule, command or agent file and on a hook's prompt "
        "(the `scoped-instructions` family) until benchmarks/false_positive/instruction_files/RESULTS.md "
        "publishes their precision there (rules.gating.MEASURING)"
    ),
    "typescript_pattern_scan.py": (
        "AAK-TAINT-001 is HIGH, below the registry's CRITICAL, from the pattern arm (no grammar, or "
        "a file whose tool registrations the data-flow arm does not recognise), which shows a process "
        "started with a value the call does not fix but not that a tool's input reaches it"
    ),
    "rust_pattern_scan.py": (
        "AAK-TAINT-001 is HIGH, below the registry's CRITICAL, from the pattern arm, which shows a "
        "command built from a `format!` string but not that a tool's input reaches it"
    ),
    "_test_paths.py": (
        "every AAK-SECRET-* and AAK-INDIA-PII-* rule but AAK-SECRET-006 and -011 is one level below "
        "the registry (CRITICAL as HIGH, HIGH as MEDIUM, MEDIUM as LOW, LOW as INFO) in a test or "
        "fixture file, where a credential or personal number is usually there on purpose"
    ),
    "mcp_gateway_deploy.py": (
        "AAK-MCP-GATEWAY-DEPLOY-001 is HIGH for a gateway port published beyond loopback, and MEDIUM "
        "for a gateway whose version no file states and for signature checks turned off, and HIGH "
        "for a reachable MCPJungle in enterprise mode; a release below 0.43.1, the Docker socket, "
        "--allow-unauthenticated and a reachable MCPJungle in development mode keep the registry's "
        "CRITICAL"
    ),
    # Not a scanner: `aak scan --live` changes one static finding after the scan.
    "live/findings.py": (
        "AAK-MCP-001 is CRITICAL for a remote server `aak scan --live` listed with no credential "
        "sent, and keeps the registry's INFO from the config alone, where a server that follows the "
        "MCP authorization spec looks the same as an open one"
    ),
}
SEVERITY_OVERRIDE_RULES = {
    "AAK-TAINT-005": {Severity.MEDIUM},
    "AAK-GIT-CONFIG-EXEC-001": {Severity.CRITICAL},
    "AAK-IDE-TASK-001": {Severity.CRITICAL},
    "AAK-MCP-001": {Severity.CRITICAL},
    "AAK-SKILL-001": {Severity.CRITICAL},
    "AAK-RUNTIME-ADV-001": {Severity.HIGH, Severity.MEDIUM, Severity.LOW},
    "AAK-RUNTIME-ADV-003": {Severity.HIGH, Severity.MEDIUM, Severity.LOW},
    "AAK-RUNTIME-ADV-004": {Severity.HIGH, Severity.MEDIUM},
    "AAK-GHA-SECRET-DUMP-001": {Severity.CRITICAL},
    "AAK-DB-DEFAULT-CRED-001": {Severity.HIGH},
    "AAK-AUTH-PLACEHOLDER-KEY-001": {Severity.HIGH},
    "AAK-MCP-TOOLBOX-AUTHREQ-001": {Severity.HIGH},
    "AAK-KNOWN-VULN-001": {Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO},
    "AAK-KNOWN-VULN-002": {Severity.HIGH, Severity.MEDIUM, Severity.LOW},
    "AAK-KNOWN-VULN-003": {Severity.CRITICAL, Severity.HIGH, Severity.LOW},
    "AAK-AGENT-SERVER-NOAUTH-001": {Severity.MEDIUM},
    "AAK-TRUST-009": {Severity.HIGH},
    "AAK-CODEX-001": {Severity.MEDIUM},
    "AAK-CODEX-002": {Severity.MEDIUM},
    "AAK-CODEX-003": {Severity.LOW},
    "AAK-SETTINGS-HELPER-001": {Severity.INFO},
    "AAK-SETTINGS-HELPER-002": {Severity.HIGH},
    "AAK-PERM-AUTOAPPROVE-001": {Severity.MEDIUM},
    "AAK-PERM-AUTOAPPROVE-002": {Severity.LOW},
    "AAK-STARTUP-HOOK-CONFTEST-001": {Severity.MEDIUM},
    "AAK-AGENT-TRUST-003": {Severity.MEDIUM},
    "AAK-WEBSOCKET-SERVER-002": {Severity.CRITICAL},
    "AAK-SKILL-INSTALL-MALICIOUS-001": {Severity.HIGH},
    "AAK-HOST-GATE-001": {Severity.HIGH},
    "AAK-AUTH-PREFIX-001": {Severity.HIGH},
    "AAK-MCP-GATEWAY-DEPLOY-001": {Severity.HIGH, Severity.MEDIUM},
    "AAK-MCP-DB-LOGIN-AUTH-001": {Severity.CRITICAL},
    "AAK-PG-HBA-NOPASS-001": {Severity.HIGH, Severity.MEDIUM},
    "AAK-MCP-AIDB-CVE-2026-141488-001": {Severity.MEDIUM},
    "AAK-TAINT-001": {Severity.HIGH},
    "AAK-AGENT-001": {Severity.INFO},
    "AAK-AGENT-002": {Severity.INFO},
    "AAK-AGENT-003": {Severity.INFO},
    "AAK-AGENT-004": {Severity.INFO},
    "AAK-AGENT-005": {Severity.INFO},
    "AAK-AGENT-006": {Severity.INFO},
    # One level lower in a test or fixture file (`scanners/_test_paths.py`).
    "AAK-SECRET-001": {Severity.HIGH},
    "AAK-SECRET-002": {Severity.HIGH},
    "AAK-SECRET-003": {Severity.HIGH},
    "AAK-SECRET-004": {Severity.MEDIUM},
    "AAK-SECRET-005": {Severity.MEDIUM},
    "AAK-SECRET-007": {Severity.LOW},
    "AAK-SECRET-008": {Severity.HIGH},
    "AAK-SECRET-009": {Severity.MEDIUM},
    "AAK-SECRET-010": {Severity.MEDIUM},
    "AAK-INDIA-PII-001": {Severity.HIGH},
    "AAK-INDIA-PII-002": {Severity.MEDIUM},
    "AAK-INDIA-PII-003": {Severity.MEDIUM},
    "AAK-INDIA-PII-004": {Severity.LOW},
    "AAK-INDIA-PII-005": {Severity.LOW},
    "AAK-INDIA-PII-006": {Severity.INFO},
}

# The fixtures root fires most scanners. These three only read configs at the
# project root, so they get their own fixture directories as roots.
SCAN_ROOTS = (
    FIXTURES,
    FIXTURES / "cves" / "cve-2026-26015-docsgpt" / "config-unsafe",
    FIXTURES / "cves" / "cve-2025-65720-gpt-researcher" / "config-unsafe",
    FIXTURES / "openapi_smells",
    FIXTURES / "limitations" / "AAK-PQC-KEX-001" / "positive",
    FIXTURES / "limitations" / "AAK-PQC-KEX-003" / "positive",
    FIXTURES / "settings-helpers" / "every-key",
    FIXTURES / "agent-permissions" / "workspace",
    FIXTURES / "agent-permissions" / "cursor-cli",
    FIXTURES / "agent-permissions" / "kiro",
    FIXTURES / "agent-permissions" / "opencode",
)

# The rules whose scanners built findings by hand until this guard existed.
# Each must fire under SCAN_ROOTS, or the runtime check passes vacuously.
FORMERLY_HAND_BUILT = {
    "AAK-AGENT-HARNESS-SHARED-STATE-001",
    "AAK-DOCSGPT-MCP-STDIO-MITM-001",
    "AAK-GPTRESEARCHER-MCP-STDIO-MITM-001",
    "AAK-IDE-TASK-001",
    "AAK-MCP-LINEAGE-STAINLESS-001",
    "AAK-MCP-OPENAPI-BLOATED-PARAMS-001",
    "AAK-MCP-OPENAPI-LAZY-DESCRIPTION-001",
    "AAK-MCP-OPENAPI-TANGLED-METHODS-001",
    "AAK-MCP-TOOL-UNSAFE-EVAL-001",
    "AAK-METIS-REFUSAL-REFEED-001",
    "AAK-METIS-SCORING-SINK-001",
    "AAK-SKILL-LIFECYCLE-ATTRIBUTION-001",
}


def _scanner_modules() -> list[Path]:
    """The scanners, then `live/`, whose findings come from `make_finding` too."""
    scanners = sorted(p for p in SCANNERS.glob("*.py") if p.name != "_helpers.py")
    return scanners + sorted(LIVE.glob("*.py"))


def _module_key(path: Path) -> str:
    """A module's key in SEVERITY_OVERRIDE_MODULES: a scanner by its name, the rest by folder too."""
    return path.name if path.parent == SCANNERS else f"{path.parent.name}/{path.name}"


def _is_finding_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "Finding"
    return isinstance(func, ast.Attribute) and func.attr == "Finding"


def _is_dataclasses_replace(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "replace"
    return (
        isinstance(func, ast.Attribute)
        and func.attr == "replace"
        and isinstance(func.value, ast.Name)
        and func.value.id == "dataclasses"
    )


def test_no_scanner_builds_a_finding_by_hand() -> None:
    offenders = [
        f"{path.name}:{node.lineno}"
        for path in _scanner_modules()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and _is_finding_call(node)
    ]
    assert not offenders, (
        "build findings with `_helpers.make_finding(rule_id, file_path, evidence, "
        "line_number)`; a hand-built Finding copies registry metadata and drifts "
        f"from it: {offenders}"
    )


def test_registry_fields_are_overridden_only_where_listed() -> None:
    problems: list[str] = []
    for path in _scanner_modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and _is_dataclasses_replace(node):
                fields = {k.arg for k in node.keywords if k.arg} & set(REGISTRY_FIELDS)
                if fields and (fields != {"severity"} or _module_key(path) not in SEVERITY_OVERRIDE_MODULES):
                    problems.append(f"{path.name}:{node.lineno} replaces {sorted(fields)}")
            elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Attribute) and target.attr in REGISTRY_FIELDS:
                        problems.append(f"{path.name}:{node.lineno} assigns .{target.attr}")
    assert not problems, (
        "a scanner may override only severity, via dataclasses.replace, and only "
        f"with a reason in SEVERITY_OVERRIDE_MODULES: {problems}"
    )


#: Roots scanned under an org policy, so the AAK-ORGPOLICY rules (which report
#: nothing without one) are compared too: (project, policy file).
POLICY_SCAN_ROOTS = ((FIXTURES / "org_policy" / "project", FIXTURES / "org_policy" / "policy.yml"),)


@pytest.fixture(scope="module")
def emitted() -> list[Finding]:
    from agent_audit_kit.policy import PolicySource, load_policy

    findings: list[Finding] = []
    for root in SCAN_ROOTS:
        findings.extend(run_scan(project_root=root).findings)
    for root, policy_file in POLICY_SCAN_ROOTS:
        policy = load_policy(PolicySource(policy_file.name, "--org-policy", path=policy_file))
        findings.extend(run_scan(project_root=root, org_policy=policy).findings)
    return findings


def _comparable(value: object) -> object:
    return list(value) if isinstance(value, (list, tuple)) else value


def test_no_scanner_crashed_under_the_scan_roots(emitted: list[Finding]) -> None:
    crashed = [f.evidence for f in emitted if f.rule_id == "AAK-INTERNAL-SCANNER-FAIL"]
    assert not crashed, f"a scanner crashed, so the metadata check below is incomplete: {crashed}"


def test_every_emitted_finding_carries_its_registry_metadata(emitted: list[Finding]) -> None:
    drift: set[str] = set()
    for finding in emitted:
        rule = RULES[finding.rule_id]
        for field in REGISTRY_FIELDS:
            got = getattr(finding, field)
            if field == "severity" and got in SEVERITY_OVERRIDE_RULES.get(finding.rule_id, set()):
                continue
            if _comparable(got) != _comparable(getattr(rule, field)):
                drift.add(f"{finding.rule_id}.{field}")
    assert not drift, f"emitted findings disagree with rules/builtin.py: {sorted(drift)}"


def test_the_formerly_hand_built_rules_all_fire_under_the_scan_roots(emitted: list[Finding]) -> None:
    """Guard the guard: a rule that never fires here is never checked above."""
    missing = FORMERLY_HAND_BUILT - {f.rule_id for f in emitted}
    assert not missing, f"no fixture under SCAN_ROOTS fires {sorted(missing)}"
