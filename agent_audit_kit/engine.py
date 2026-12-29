from __future__ import annotations

import importlib
import os
import time
import traceback
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from agent_audit_kit.models import Category, Finding, ScanResult, Severity, SCANNER_FAIL_RULE_ID
from agent_audit_kit.rules.builtin import all_rule_ids, get_rule
from agent_audit_kit.surfaces import SURFACE_SCOPES, count_agent_surfaces

if TYPE_CHECKING:
    from agent_audit_kit.custom_rules.model import CustomRule
    from agent_audit_kit.policy.model import OrgPolicy

# What other code may import from here; `run_scan` is also part of the package's
# public API (`agent_audit_kit.__all__`, docs/reference/python-api.md). Every
# other name, `_`-prefixed or not, is internal.
__all__ = ["run_scan", "ScannerLoadError", "scanner_manifest", "reset_registry"]


ScanFn =Callable[..., tuple[list[Finding], set[str]]]


class ScannerLoadError(RuntimeError):
    """Raised when strict_loading is enabled and a scanner fails to import."""


@dataclass
class ScannerRegistration:
    name: str
    scan_fn: ScanFn
    kwargs_keys: list[str] = field(default_factory=list)


#: The keyword arguments of a scanner that reads this user's agent configs under
#: `include_user_config` and, under `surface_scope="machine"` (`aak scan --machine`),
#: this user's and the machine-wide ones alone, from the surface table's user and
#: system rows (`surfaces.host_files`), never walking a tree. A machine scan runs only
#: the scanners that declare `surface_scope`.
_HOST_KWARGS = ["include_user_config", "surface_scope"]

#: The org-policy scanner's display name: `aak scan` files a policy file the capped
#: reader refuses against it, so the INCOMPLETE line names it.
ORG_POLICY_SCANNER = "Org policy allow and deny lists (AAK-ORGPOLICY-*)"

_OPTIONAL_SCANNERS: list[tuple[str, str, list[str]]] = [
    ("agent_config", "Agent config", _HOST_KWARGS),
    ("tool_poisoning", "Tool poisoning", _HOST_KWARGS),
    ("taint_analysis", "Taint analysis", []),
    ("transport_security", "Transport security", _HOST_KWARGS),
    ("mcp_audit_config", "MCP server and Claude Code telemetry switched off (AAK-MCP-AUDIT-002, AAK-TELEMETRY-OFF-001)", []),
    ("pq_kex", "Post-quantum key exchange switched off in code, runtime settings or go.mod", []),
    ("a2a_protocol", "A2A protocol", []),
    ("pq_certs", "Committed CA certificates on P-256 or smaller curves, and the certificate inventory", []),
    ("a2a_code", "A2A client and push-notification code on the Python a2a-sdk (AAK-A2A-015/016/017)", []),
    ("legal_compliance", "Legal compliance", []),
    ("typescript_pattern_scan", "TypeScript and JavaScript tool-handler data flow (tree-sitter) and sink patterns", []),
    ("rust_pattern_scan", "Rust MCP tool-handler data flow (rmcp) and sink patterns", []),
    ("jvm_taint", "Java and Kotlin tool-handler data flow (Spring AI, LangChain4j, MCP Java and Kotlin SDKs)", []),
    ("csharp_taint", "C# tool-handler data flow (MCP C# SDK, Semantic Kernel)", []),
    ("go_taint", "Go MCP tool-handler data flow (mcp-go, go-sdk)", []),
    ("ruby_php_swift_sinks", "Ruby and PHP tool-handler data flow, Swift tool-handler sink patterns (MCP Ruby, PHP and Swift SDKs)", []),
    ("pin_drift", "Pin drift", []),
    ("marketplace_manifest", "Marketplace manifest", []),
    ("skill_poisoning", "Skill poisoning", []),
    ("mcp_auth_patterns", "MCP auth patterns", []),
    ("ssrf_patterns", "SSRF patterns", []),
    ("oauth_misconfig", "OAuth 2.1 misconfig", []),
    ("hook_rce", "Hook RCE", []),
    ("ide_task_rce", "VS Code IDE task/launch folder-open RCE", []),
    ("agent_trust_surface", "Agent config/skill auto-trust (headless -p in CI)", _HOST_KWARGS),
    ("codex_config", "Codex config: approval policy, sandbox and sandbox network access (AAK-CODEX-001/002/003)",
     _HOST_KWARGS),
    ("settings_helpers", "Agent settings that run commands outside hooks, and project plugin marketplaces",
     _HOST_KWARGS),
    ("agent_permissions", "Client configs that approve commands, edits or tools without asking",
     _HOST_KWARGS),
    ("skill_composition", "Skill-set capability-union composition (AAK-AGENT-COMPOSE-001)", []),
    ("composition", "Capability-graph composition (AAK-COMPOSE-001/002/003)", []),
    ("agentic_skills", "OWASP Agentic Skills Top 10 (AAK-AST02/03/04/05/10)", []),
    ("skill_install_names", "Skill install and run lines vs the malicious-release feed (AAK-SKILL-INSTALL-*)", []),
    ("session_splice", "Session-scoped tool-call argument splicing (AAK-AGENT-COMPOSE-002)", []),
    ("langchain_vuln", "LangChain vulnerabilities", []),
    ("routines", "Claude Code routines", []),
    ("mcp_tasks", "MCP Tasks leakage", []),
    ("india_pii", "India PII", []),
    ("healthcare_ai", "Healthcare AI legal triggers", []),
    ("state_privacy", "US state consumer privacy", []),
    ("admt_documentation", "Colorado SB 26-189 ADMT developer documentation", []),
    ("eu_ai_act_art50", "EU AI Act Art. 50 transparency (in force 2026-08-02)", []),
    ("customer_ai", "Customer-facing AI: stated limitations and a way to reach a person", []),
    ("stdio_injection", "Ox MCP STDIO command-injection", []),
    ("neo4j_cve", "mcp-neo4j-cypher CVE-2026-35402", []),
    ("log_injection", "MCP tool log-injection (CVE-2026-6494)", []),
    ("mcp_middleware", "MCPwn twin-route middleware asymmetry (CVE-2026-33032)", []),
    ("oauth_surface", "Third-party OAuth surface (VERCEL-2026-04-19)", []),
    ("transport_limits", "Transport body-size limits (CVE-2026-39313)", []),
    ("mcp_sdk_hardening", "Upstream MCP SDK STDIO hardening (OX-MCP-2026-04-15)", []),
    ("dns_rebind", "MCP SDK DNS-rebinding (CVE-2025-66414/66416, CVE-2026-35568/35577)", []),
    ("gha_hardening", "GitHub Actions SHA-pin, secret-dump and publish-gate (AAK-GHA-PUBLISH-GATE-001) policy", []),
    ("log_token_leak", "Token-shaped values in log sinks (CVE-2026-20205)", []),
    ("ssrf_redirect", "SSRF: validate-then-fetch with redirects (CVE-2026-41481)", []),
    ("ssrf_toctou", "SSRF: validate-then-fetch DNS-rebind / TOCTOU (CVE-2026-41488)", []),
    ("mcp_destination_guard",
     "MCP-configured destination unguarded: absence or guard-application asymmetry "
     "(CVE-2026-86122 / CVE-2026-85666)", []),
    ("denylist_sandbox", "Deny-list used as a Python sandbox boundary (CVE-2026-81096)", []),
    ("jvm_mcp_sdk_pins", "JVM MCP SDK pins in Gradle / Maven manifests (CVE-2026-53937, CVE-2026-108714)", []),
    ("toxic_flow", "Toxic-flow source/sink pair scoring", []),
    ("mcp_stdio_params", "MCP StdioServerParameters config-to-spawn taint (OX-MCP-2026-04-25)", []),
    ("mcp_marketplace_fetch", "MCP marketplace-fetch → StdioServerParameters", []),
    ("mcp_server_auth", "MCP server-author missing auth (Azure MCP, CVE-2026-32211)", []),
    ("splunk_mcp_config", "splunk-mcp-server config-side token-leak (CVE-2026-20205)", []),
    ("prtitle_ipi", "PR-title indirect prompt injection (Comment-and-Control 2026-04-25)", []),
    ("mcp_fhi", "MCP function-hijacking adversarial tool descriptions (arXiv 2604.20994)", []),
    ("mcp_atlassian", "Atlassian MCP RCE chain (CVE-2026-27825/27826)", []),
    ("ipi_wild_corpus", "Wild IPI payload corpus (2026-04-24)", []),
    ("mcp_inspector_cve", "MCPJam Inspector vendored fork (CVE-2026-23744)", []),
    ("project_deal_drift", "Project Deal economic-drift (Anthropic 2026-04-26)", []),
    ("langgraph_toolnode", "LangGraph ToolNode positional-list regression (1.0.11)", []),
    ("deepseek_v4_tool_injection", "DeepSeek V4 MoE-routed tool injection", []),
    ("social_agent_hijack", "Social-agent auto-reply hijack (BHASIA 2026)", []),
    ("crewai_rce_chain", "CrewAI four-CVE chain (CERT/CC VU#221883)", []),
    ("langchain_prompt_loader", "LangChain load_prompt path traversal (CVE-2026-34070)", []),
    ("docsgpt_transport_flip", "DocsGPT MCP transport-flip MITM (OX-MCP-2026-05-01)", []),
    ("gpt_researcher_transport_flip", "GPT-Researcher MCP transport-flip MITM (OX-MCP-2026-05-01)", []),
    ("mcp_tool_unsafe_eval", "Unsafe eval/exec inside @mcp.tool handler (CVE-2026-44717 class)", []),
    ("openapi_smells", "OpenAPI smells for MCP-on-REST (Hermes paper, arXiv:2605.14312)", []),
    ("metis_pomdp", "Metis POMDP closed-loop reasoning defense (arXiv:2605.10067)", []),
    ("stainless_lineage", "Stainless-generator provenance (Anthropic acquisition 2026-05-18)", []),
    ("skill_lifecycle_attribution", "Skill lifecycle outcome-attribution (SkillsVote, arXiv:2605.18401)", []),
    ("agent_harness_shared_state", "Multi-agent shared-state lock (Code-as-Harness, arXiv:2605.18747)", []),
    ("mcp_sampling_capability", "MCP `sampling` capability consent guard, and sampling requests for every server's context", []),
    ("mcp_server_results", "MCP server results and elicitation requests: public cache scope on per-caller results, credentials in form or URL elicitation", []),
    ("mcp_client_handlers", "MCP client handling of server URLs and icons: elicitation URLs opened without consent, resource links fetched unchecked, icons written into HTML", []),
    ("mcp_auth_2026", "MCP authorization: client ID metadata documents fetched or used unchecked, insecure metadata documents, ID-JAGs accepted unverified or requested with no audience", []),
    ("mcp_meta_trust", "Decisions on values a peer or the model chose: self-reported clientInfo and serverInfo, Mcp-Param headers in code and gateway configs", []),
    ("mcp_stateless_migration", "MCP 2026-07-28 stateless-migration smells (SEP-2567/1442/2575)", []),
    ("eu_ai_act_art15_locale", "EU AI Act Art. 15 multilingual-eval coverage (advisory)", []),
    ("mcp_tunnel", "MCP Tunnels gateway config + credential exposure (Anthropic 2026-05-19 research preview)", []),
    ("sandbox_self_disable", "Tool-schema sandbox self-disable parameter (CVE-2026-42074)", []),
    ("shared_resource_authz", "Shared/multi-agent resource missing per-actor authz (CVE-2026-44654)", []),
    ("mcp_stdio_launcher", "MCP stdio launcher-injection config (CVE-2026-40933)", _HOST_KWARGS),
    ("mcp_toolgate_asymmetry", "MCP tool-gate list-vs-call enforcement asymmetry (CVE-2026-46519)", []),
    ("mcp_env_placeholder_exfil", "MCP ${VAR} env-placeholder secret exfiltration (CVE-2026-32625)", []),
    ("mcp_http_noauth_server", "Unauthenticated MCP HTTP/SSE server on 0.0.0.0 / wildcard CORS", []),
    ("mcp_transport_session_unauth", "MCP HTTP transport on every interface with no caller credential (CVE-2026-82456)", []),
    ("ssrf_bracketed_host", "SSRF guard classifies a bracketed IPv6 hostname (CVE-2026-80347)", []),
    ("mcp_tools_list_unbounded", "MCP tool catalogue built from an unbounded upstream response (CVE-2026-84289)", []),
    ("approval_parser_desync", "Command-safety parser vs PowerShell stop-parsing token (CVE-2026-19591)", []),
    ("ufo_mobile_mcp", "Microsoft UFO mobile MCP servers unauthenticated on 8020/8021 (CVE-2026-73296)", []),
    ("policy_truncation", "Deny policy evaluated on a truncated copy of the executed value (CVE-2026-73614 class)", []),
    ("policy_failopen", "Policy gates that open on an unknown verdict or a missing policy module", []),
    ("mcp_sidecar_http", "MCP server binds an unauthenticated sidecar dashboard on loopback (2026-08 wave)", []),
    ("quoted_shell_interp", "Tool argument interpolated into a shell command despite quoting (CVE-2026-55157 class)", []),
    ("llm_sql_rce", "LLM-generated SQL on an RCE-capable DB role (CVE-2026-25879)", []),
    ("skill_untrusted_exec_path", "Untrusted-search-path exec override in skill/install flow (CVE-2026-53819)", []),
    ("argv_toctou", "Argv rebuilt after allowlist approval before spawn (CVE-2026-53822)", []),
    ("mcp_noauth_default", "MCP server unauthenticated-by-default / fail-open auth (CVE-2026-48814)", []),
    ("mcp_auth_pathtraversal", "MCP bearer-token joined into session file path (CVE-2026-52830)", []),
    ("mcp_server_card", "MCP Server Card static audit (SEP-1649 /.well-known/mcp/server-card.json)", []),
    ("mcp_ssrf_toolarg", "MCP tool-arg URL SSRF (CVE-2026-14748)", []),
    ("mcp_deprecated_features", "MCP 2026-07-28 deprecated features roots/sampling/logging (SEP-2577/2596)", []),
    ("mcp_routing_desync", "MCP 2026-07-28 routable-header ↔ body desync (SEP-2243)", []),
    ("mcp_apps_ui", "MCP Apps UI iframe sandbox / sanitization (SEP-1865)", []),
    ("mcp_codeexec_sandbox", "Code-execution tool sandboxes with open runtime permissions (prefab-ui GenerativeUI, Deno)", []),
    ("mcp_browser_attach", "Browser-automation MCP servers that can reach the user's own browser", _HOST_KWARGS),
    ("llm_call_shapes", "Unescaped prompt delimiters and request handlers with no output cap", []),
    ("mcp_tool_names", "Near-duplicate tool names across configured MCP servers", _HOST_KWARGS),
    ("websocket_server", "WebSocket servers for MCP, model and policy traffic with open defaults", []),
    ("agent_gates", "Gates that pass on nothing (optional trust inputs, fail-open PreToolUse hooks, wildcard subagents)", []),
    ("mcp_authz_code", "MCP authorization on caller input, across handlers, and the token audience", []),
    ("mcp_server_code", "MCP server code: env dumps, leaked exception text, false annotations, trusted requestState", []),
    ("mcp_toolbox_hosts", "MCP Toolbox launches with an open Host or Origin check (CVE-2026-11624)", []),
    ("mcp_toolbox_authreq", "MCP Toolbox tools whose authRequired the server ignores (CVE-2026-115487)", []),
    ("mcp_cve_pins_2026_07", "MCP/agent CVE version-pins — 2026-07 disclosure wave", []),
    ("container_image_pins", "Container image tag pins for image-only MCP platforms (Obot, MetaMCP, heym, mcp-filesystem-server, Dify, mcp-k6)", []),
    ("mcp_gateway_deploy", "MCP gateway deployments: Docker MCP Gateway release, open port, Docker socket (CVE-2026-76092/76099)", []),
    ("mcp_header_class", "Request header chooses the class a server imports and runs (CVE-2026-142487)", []),
    ("mcp_schema_ref_fetch", "MCP client resolves the $refs in a server's tool schema with a fetching resolver (CVE-2026-144453)", []),
    ("mcp_tool_schema", "MCP tool schemas and icons: network $refs, secrets in x-mcp-header, schema bounds, unsafe icons",
     _HOST_KWARGS),
    ("mcp_extensions", "Experimental MCP extensions not pinned to a tag or commit", []),
    ("mcp_db_login_auth", "Database-login authentication, password-free pg_hba lines, AIDB MCP endpoint (CVE-2026-141488)", []),
    ("pq_server_config", "Server, proxy and SSH configs that leave no post-quantum key exchange", []),
    ("startup_hooks", "Python startup hooks (.pth, .start, sitecustomize), npm install scripts (litellm 1.107.0) and conftest.py environment flows", []),
    ("mcp_hidden_loader", "Hidden loaders in Python source: a hidden interpreter fed code over stdin, VirtualAlloc with CreateThread (MIOU fake MCP servers)", []),
    ("malicious_releases", "Known malicious releases from the offline feed (OSV MAL- records, image digests)",
     _HOST_KWARGS),
    ("malicious_extensions", "Installed editor extensions the malicious-release feed lists (Cursor, VS Code)",
     _HOST_KWARGS),
    ("host_versions", "Installed MCP host releases against host advisories (LM Studio; --machine and --include-user-config only)",
     _HOST_KWARGS),
    ("known_vulns", "Locked, pinned, installed and launched packages against OSV advisories (offline feed)",
     _HOST_KWARGS),
    ("known_vulns_launch", "Launched MCP servers, binaries and images against NVD advisories (offline feed)", _HOST_KWARGS),
    ("agent_server_noauth", "OpenHands sandbox agent server without a session key (CVE-2026-112346)", []),
    ("runtime_advisories", "Runtime and bundled-codec advisories: Node.js, PHP, Python, Brotli (PHP2Shell, CVE-2026-111497)", []),
    ("pq_runtime", "Runtimes older than the first release with post-quantum key exchange on by default", []),
    ("model_artifacts", "Model artifacts: pickle-based model files, pickle model loads and trust_remote_code", []),
    ("llm_gateway_config", "LLM gateway configs: LiteLLM proxy keys, weak master key, forwarded-for allow-list", []),
    ("vector_store_deploy", "Vector stores a compose file runs with no authentication on a published port", []),
    ("database_default_creds", "Databases a compose file publishes beyond loopback with a password anyone can guess", []),
    ("placeholder_key", "Server keys that fall back to a placeholder anyone can read (CVE-2026-155908)", []),
    ("guardrail_config", "NeMo Guardrails configurations with no input or output rail", []),
    # Reads nothing unless `run_scan` is given an org policy with allow or deny lists.
    ("org_policy", ORG_POLICY_SCANNER, ["org_policy", *_HOST_KWARGS]),
]


#: The always-on core, by module, in the order the registry runs them: each takes
#: the kwargs named, and none may fail to import (no ImportError guard).
_CORE_SCANNERS: list[tuple[str, str, list[str]]] = [
    ("mcp_config", "MCP configuration", _HOST_KWARGS),
    ("hook_injection", "Hook injection", _HOST_KWARGS),
    ("trust_boundary", "Trust boundary", _HOST_KWARGS),
    ("git_config", "Git config", []),
    ("secret_exposure", "Secret exposure", ["ignore_paths"]),
    ("supply_chain", "Supply chain", _HOST_KWARGS),
]


def registered_modules() -> frozenset[str]:
    """The module names of every scanner the registry would load, from the two
    tables, with nothing imported (`scanner_surfaces` checks its keys against it)."""
    return frozenset(m for m, _n, _k in (*_CORE_SCANNERS, *_OPTIONAL_SCANNERS))


def _build_registry(
    strict_loading: bool = False,
    only_modules: frozenset[str] | None = None,
) -> list[ScannerRegistration]:
    """Import the scanners and register them in run order.

    With `only_modules`, only the modules named are imported, core ones included:
    `aak check-file` runs the few scanners that read one kind of file, and
    importing all of them costs more than running the few (`fastpath`). A name no
    table lists raises ValueError, so a typo cannot quietly select nothing.
    """
    if only_modules is not None:
        unknown = sorted(only_modules - registered_modules())
        if unknown:
            raise ValueError(f"not registered scanner modules: {', '.join(unknown)}")
    regs: list[ScannerRegistration] = []
    for module_name, display_name, kwargs in _CORE_SCANNERS:
        if only_modules is not None and module_name not in only_modules:
            continue
        module = importlib.import_module(f"agent_audit_kit.scanners.{module_name}")
        regs.append(ScannerRegistration(display_name, module.scan, kwargs))
    for module_name, display_name, kwargs in _OPTIONAL_SCANNERS:
        if only_modules is not None and module_name not in only_modules:
            continue
        try:
            module = importlib.import_module(f"agent_audit_kit.scanners.{module_name}")
        except ImportError as exc:
            if strict_loading:
                raise ScannerLoadError(
                    f"Scanner '{module_name}' failed to import: {exc}"
                ) from exc
            continue
        regs.append(ScannerRegistration(display_name, module.scan, kwargs))
    return regs


def reset_registry() -> None:
    """Clear the cached scanner registries (for tests that toggle strict_loading)."""
    _REGISTRY.clear()
    _SELECTED.clear()


# Keyed by ``strict_loading``. A single shared slot would bake the first
# caller's mode in permanently: ``scanner_manifest()`` (strict_loading=False)
# running before ``run_scan(strict_loading=True)`` left the strict caller
# reading a lenient registry, so a scanner that failed to import was silently
# skipped instead of raising ScannerLoadError.
_REGISTRY: dict[bool, list[ScannerRegistration]] = {}

# The registries of a selection (`run_scan(only_modules=...)`), keyed by mode and
# selection. A selection is taken from the full registry when that is already
# built, so it costs no import and runs the same registrations.
_SELECTED: dict[tuple[bool, frozenset[str]], list[ScannerRegistration]] = {}


def _module_of(reg: ScannerRegistration) -> str:
    return reg.scan_fn.__module__.rsplit(".", 1)[-1]


def _get_registry(
    strict_loading: bool = False,
    only_modules: frozenset[str] | None = None,
) -> list[ScannerRegistration]:
    if only_modules is not None:
        key = (strict_loading, frozenset(only_modules))
        if key not in _SELECTED:
            if strict_loading in _REGISTRY:
                _SELECTED[key] = [r for r in _REGISTRY[strict_loading] if _module_of(r) in key[1]]
            else:
                _SELECTED[key] = _build_registry(strict_loading=strict_loading, only_modules=key[1])
        return _SELECTED[key]
    if strict_loading not in _REGISTRY:
        _REGISTRY[strict_loading] = _build_registry(strict_loading=strict_loading)
    return _REGISTRY[strict_loading]


def scanner_manifest() -> list[dict[str, str]]:
    """The scanner modules the engine actually runs, as sorted ``{module, name}``.

    This is the authoritative source for the scanner count and for
    ``scanners.json``: it lists exactly what ``run_scan`` dispatches to, so it
    cannot drift from behaviour the way a directory listing can. Back-compat
    shims (e.g. ``typescript_scan``, which only re-exports the registered
    ``typescript_pattern_scan``) are not in the registry and are not counted —
    they add no detection. Reproduce it with ``agent-audit-kit scanners --json``.
    """
    seen: dict[str, str] = {}
    for reg in _get_registry():
        seen.setdefault(_module_of(reg), reg.name)
    return [{"module": m, "name": n} for m, n in sorted(seen.items())]


def _scanner_fail_finding(scanner_name: str, exc: BaseException) -> Finding:
    """Build an INFO finding marking that a scanner crashed."""
    rule = get_rule("AAK-INTERNAL-SCANNER-FAIL")
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        description=rule.description,
        severity=Severity.INFO,
        category=Category.AGENT_CONFIG,
        file_path="<scanner>",
        line_number=None,
        evidence=f"scanner={scanner_name!r} error={type(exc).__name__}: {exc}",
        remediation=rule.remediation,
    )


def _time_budget_finding(scanner_name: str, budget: float | None, *, started: bool) -> Finding:
    """An INFO finding marking a scanner the time budget stopped (`started`) or kept
    from starting. The scanner-failure rule, as for a refused file: the rules the
    scanner owns were not evaluated, which is what that rule records, and it keeps
    the scan INCOMPLETE through every filter. The evidence starts
    `scanner='<name>' error=`, the prefix `ScanResult.failed_scanners` reads."""
    rule = get_rule(SCANNER_FAIL_RULE_ID)
    what = (
        "stopped before it finished, so none of its findings are reported" if started
        else "not run"
    )
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        description=rule.description,
        severity=Severity.INFO,
        category=Category.AGENT_CONFIG,
        file_path="<scanner>",
        line_number=None,
        evidence=(
            f"scanner={scanner_name!r} error=TimeBudget: {what}: the scan's time budget of "
            f"{budget:g} s (--max-scan-time) was spent; the rules it owns were not evaluated"
        ),
        remediation=rule.remediation,
    )


def _refused_file_findings(scanner_name: str, refused: dict[str, str], project_root: Path) -> list[Finding]:
    """One INFO finding per file a scanner refused (see
    `scanners._helpers.refuse`), filed against that file.

    The scanner-failure rule, not a new one: the condition is the scanner not
    evaluating its rules on that file, which is what the rule records, and the
    rule carries what makes that impossible to miss. It is kept through
    `--rules` filters and severity floors, and `aak scan` exits 1 as
    INCOMPLETE unless `--allow-scanner-failure`. The evidence starts
    `scanner='<name>' error=`, the prefix the JSON report reads the scanner's
    name back from, and names the file and the reason.
    """
    from agent_audit_kit.scanners._helpers import _parts_below

    rule = get_rule(SCANNER_FAIL_RULE_ID)
    findings: list[Finding] = []
    for path, reason in refused.items():
        parts = _parts_below(Path(path), project_root)
        shown = "/".join(parts) if parts else path
        findings.append(Finding(
            rule_id=rule.rule_id,
            title=rule.title,
            description=rule.description,
            severity=Severity.INFO,
            category=Category.AGENT_CONFIG,
            file_path=shown,
            line_number=None,
            evidence=(
                f"scanner={scanner_name!r} error=RefusedFile: {shown}: {reason}; "
                "the rules it owns were not evaluated on this file"
            ),
            remediation=rule.remediation,
        ))
    return findings


#: Whether this platform writes paths with backslashes. On Windows a scanner that
#: turned a `Path` into text the native way gave `.claude\settings.json`, which no
#: rule's `/` spelling equals, `--ignore-paths` never matched, and SARIF wrote as
#: its artifact URI. A test sets this to read Windows paths on any OS.
_BACKSLASH_PATHS = os.sep == "\\"


def _posix(text: str) -> str:
    """``text``, a path a scanner reported, with each backslash written as `/`.

    Called only where the platform separator is a backslash, which no Windows file
    name can contain, so nothing is lost; on POSIX a backslash is a legal name
    character and is left alone.
    """
    return text.replace("\\", "/")


def _posix_paths(findings: list[Finding], files: set[str]) -> set[str]:
    """Rewrite each finding's path, its related locations' paths, and ``files`` in
    POSIX form; returns the rewritten ``files``, where two spellings of one file
    become one entry."""
    for finding in findings:
        if finding.file_path and "\\" in finding.file_path:
            finding.file_path = _posix(finding.file_path)
        for location in finding.related_locations:
            shown = location.get("file_path")
            if isinstance(shown, str) and "\\" in shown:
                location["file_path"] = _posix(shown)
    return {_posix(name) if isinstance(name, str) else name for name in files}


def _absolute(text: str, home: Path) -> str:
    """A path a machine-scope scanner reported, absolute in POSIX form: a file below
    the home directory is reported relative to it, a machine-wide file absolute
    already, and `<scanner>`-style placeholders are left alone."""
    if not text or text.startswith("<") or Path(text).is_absolute() or text.startswith("/"):
        return text
    return (home / text).as_posix()


def _absolute_paths(findings: list[Finding], files: set[str], home: Path) -> set[str]:
    """In a machine scan, every finding's path, its related locations' paths and
    `files` absolute in POSIX form (`_absolute`); returns the rewritten `files`."""
    for finding in findings:
        finding.file_path = _absolute(finding.file_path, home)
        for location in finding.related_locations:
            shown = location.get("file_path")
            if isinstance(shown, str):
                location["file_path"] = _absolute(shown, home)
    return {_absolute(name, home) if isinstance(name, str) else name for name in files}


def run_scan(
    project_root: Path,
    include_user_config: bool = False,
    ignore_paths: list[str] | None = None,
    rules: list[str] | None = None,
    exclude_rules: list[str] | None = None,
    verbose_callback: Callable[[str], None] | None = None,
    strict_loading: bool = False,
    max_feed_age_days: int | None = None,
    only_modules: frozenset[str] | None = None,
    scope: str = "project",
    custom_rules: Sequence[CustomRule] = (),
    org_policy: OrgPolicy | None = None,
    drop: Callable[[Finding], bool] | None = None,
    time_budget: float | None = None,
) -> ScanResult:
    """Run every registered scanner over `project_root` and assemble the result.

    `max_feed_age_days` is the age past which the malicious-release and advisory
    feeds are reported stale in `ScanResult.data_feeds` (`aak scan --max-feed-age`;
    None is `malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS`, 0 turns the age test off).

    `only_modules` runs only the scanner modules named (`scanner_manifest()`'s
    `module` values) and imports no other: `aak check-file` runs the ones that
    read one kind of file (`scanner_surfaces.modules_for`). None runs them all.
    `rules_evaluated` still counts the active rule set, not the rules the
    selected modules own.

    `scope="machine"` (`aak scan --machine`) reads this user's and the machine-wide
    agent configs instead of a project: only the scanners that declare
    `surface_scope` run (of `only_modules`, when given), each reading the surface
    table's user and system rows, `project_root` is the home directory whatever
    is passed, every path in the result is absolute, and `rules_evaluated` counts
    the rules those scanners name.

    `custom_rules` (`custom_rules.load_for_scan`, `aak scan --custom-rules`) run after
    the scanners, as the step "Custom rules" (`custom_rules.evaluate`): they join the
    active rule set unless `rules` names a set without them, `exclude_rules` and
    `ignore_paths` apply to them, and `rules_evaluated` counts them. They do not run
    under `only_modules`. A caller that formats the result wraps the scan and the
    formatting in `rules.lookup.active(custom_rules)`, so the reports can describe them.

    `org_policy` (`policy.load_policy`, `aak scan --org-policy`) is what the
    `org_policy` scanner judges the project against (AAK-ORGPOLICY-*); None, or a
    policy with no allow or deny list, makes it read nothing. Its floor and
    severity overrides are applied by `aak scan`, not here.

    `drop` leaves out each finding it returns True for, where `exclude_rules` and
    `ignore_paths` leave theirs out (before the stand-down passes, which then see
    neither): a nested `.agent-audit-kit.yml`'s `exclude-rules` and `ignore-paths`
    below its directory (`commands._policy_scan.drop_filter`).

    `time_budget` is how many seconds the scanners and the custom rules may run
    (`aak scan --max-scan-time`; None or 0, no limit). Once it is spent no scanner
    starts, and one still running stops at its next file read
    (`scanners._helpers.ScanTimeSpent`). Each scanner stopped or not run is one
    INFO AAK-INTERNAL-SCANNER-FAIL finding, its own findings are left out, and the
    result is incomplete (`ScanResult.scanner_failures`), as for a scanner that
    crashed.
    """
    return _scan(
        project_root,
        include_user_config=include_user_config,
        ignore_paths=ignore_paths,
        rules=rules,
        exclude_rules=exclude_rules,
        verbose_callback=verbose_callback,
        strict_loading=strict_loading,
        max_feed_age_days=max_feed_age_days,
        only_modules=only_modules,
        scope=scope,
        custom_rules=custom_rules,
        org_policy=org_policy,
        drop=drop,
        time_budget=time_budget,
    )


def _scan(
    project_root: Path,
    *,
    include_user_config: bool = False,
    ignore_paths: list[str] | None = None,
    rules: list[str] | None = None,
    exclude_rules: list[str] | None = None,
    verbose_callback: Callable[[str], None] | None = None,
    strict_loading: bool = False,
    max_feed_age_days: int | None = None,
    only_modules: frozenset[str] | None = None,
    files_read: dict[str, set[str]] | None = None,
    scope: str = "project",
    custom_rules: Sequence[CustomRule] = (),
    org_policy: OrgPolicy | None = None,
    drop: Callable[[Finding], bool] | None = None,
    time_budget: float | None = None,
) -> ScanResult:
    """`run_scan`'s body. `files_read`, when given, is filled with the files each
    module reported reading (POSIX, relative to the root), keyed by module name:
    `fastpath` asks whether any scanner read the one file it checks."""
    if scope not in SURFACE_SCOPES:
        raise ValueError(f"scope must be one of {SURFACE_SCOPES}, not {scope!r}")
    start = time.monotonic()
    result = ScanResult(scope=scope)
    machine = scope == "machine"
    if machine:
        project_root = Path.home()

    def _log(msg: str) -> None:
        if verbose_callback:
            verbose_callback(msg)

    active_rules = set(rules) if rules else set(all_rule_ids()) | {r.rule_id for r in custom_rules}
    if exclude_rules:
        active_rules -= set(exclude_rules)
    result.rules_evaluated = len(active_rules)
    result.rules_run = frozenset(active_rules)
    read_by: dict[str, set[str]] = {}

    all_scanned_files: set[str] = set()
    all_findings: list[Finding] = []
    if _BACKSLASH_PATHS and ignore_paths:
        # `--ignore-paths tests\fixtures` on Windows: compared with POSIX paths
        # below and in secret_exposure, so written the same way.
        ignore_paths = [_posix(p) for p in ignore_paths]

    kwargs_map: dict[str, Any] = {
        "include_user_config": include_user_config,
        "ignore_paths": ignore_paths,
        "surface_scope": scope,
        "org_policy": org_policy,
    }

    # A file a scanner's parser refuses (nested too deep, YAML aliases grown too
    # large) costs that file alone: the scanner goes on, and each refusal is
    # reported against its file (see `scanners._helpers.refuse`).
    from agent_audit_kit.scanners import _taint
    from agent_audit_kit.scanners._helpers import ScanTimeSpent, collecting_refusals, scan_deadline, sharing_parses

    # `_taint.recording` counts the files that register tools, per language, and
    # how many the data-flow engine decided, for `result.analysis` below.
    # A full scan calls `_get_registry` with the mode alone, as it always has, so a
    # test that stands its own registry in for it keeps working.
    registry = (
        _get_registry(strict_loading=strict_loading) if only_modules is None
        else _get_registry(strict_loading=strict_loading, only_modules=only_modules)
    )
    if machine:
        # A new list over the cached one: the mode-keyed and selection caches keep
        # every registration, whichever scope asked first.
        registry = [reg for reg in registry if "surface_scope" in reg.kwargs_keys]
    # The time budget counts from here: loading the scanners is not theirs to spend.
    deadline = time.monotonic() + time_budget if time_budget else None

    def spent() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    # Each Python file is parsed once for the whole run, and its tree shared with
    # every scanner that parses the same text (`_helpers.sharing_parses`).
    with _taint.recording() as candidates, sharing_parses(), scan_deadline(deadline):
        for reg in registry:
            if spent():
                all_findings.append(_time_budget_finding(reg.name, time_budget, started=False))
                _log(f"  {reg.name}: not run, the time budget is spent")
                continue
            _log(f"Scanning {reg.name}...")
            scanner_kwargs: dict[str, Any] = {"project_root": project_root}
            for key in reg.kwargs_keys:
                if key in kwargs_map:
                    scanner_kwargs[key] = kwargs_map[key]
            try:
                with collecting_refusals() as refused:
                    findings, files = reg.scan_fn(**scanner_kwargs)
            except ScanTimeSpent:
                all_findings.append(_time_budget_finding(reg.name, time_budget, started=True))
                _log(f"  {reg.name}: stopped, the time budget is spent")
                continue
            except Exception as exc:  # noqa: BLE001 — intentional broad catch; see docstring
                _log(f"  {reg.name}: CRASHED ({type(exc).__name__}: {exc})")
                _log(traceback.format_exc())
                all_findings.append(_scanner_fail_finding(reg.name, exc))
                continue
            all_findings.extend(findings)
            all_findings.extend(_refused_file_findings(reg.name, refused, project_root))
            all_scanned_files.update(files)
            read_by.setdefault(reg.scan_fn.__module__, set()).update(files)
            if files_read is not None:
                files_read.setdefault(_module_of(reg), set()).update(
                    _posix(f) if _BACKSLASH_PATHS and isinstance(f, str) else f for f in files
                )
            _log(f"  {reg.name}: {len(files)} files, {len(findings)} findings")
            for path, reason in refused.items():
                _log(f"  {reg.name}: refused {path}: {reason}")
    # Which analysis decided the code-flow rules, per language: a report can say
    # that pattern matching ran instead of data flow, rather than pass in silence.
    result.analysis = _taint.analysis_summary(candidates)

    # Custom rules, after the scanners and run as one: a crash or a file they did not
    # finish is reported as a scanner's is.
    wanted_custom = [r for r in custom_rules if r.rule_id in active_rules] if only_modules is None else []
    if wanted_custom and spent():
        from agent_audit_kit.custom_rules import evaluate as custom_evaluate

        all_findings.append(_time_budget_finding(custom_evaluate.SCANNER_NAME, time_budget, started=False))
    elif wanted_custom:
        from agent_audit_kit.custom_rules import evaluate as custom_evaluate

        _log(f"Scanning {custom_evaluate.SCANNER_NAME}...")
        with collecting_refusals() as refused, scan_deadline(deadline):
            try:
                custom_run = custom_evaluate.run(
                    project_root, wanted_custom, include_user_config=include_user_config, surface_scope=scope,
                )
            except ScanTimeSpent:
                all_findings.append(_time_budget_finding(custom_evaluate.SCANNER_NAME, time_budget, started=True))
                refused.clear()
            except Exception as exc:  # noqa: BLE001 — as for a registered scanner
                _log(traceback.format_exc())
                all_findings.append(_scanner_fail_finding(custom_evaluate.SCANNER_NAME, exc))
            else:
                all_findings.extend(custom_run.findings)
                all_scanned_files.update(custom_run.files)
                result.notices.extend(custom_run.notices)
                _log(f"  {custom_evaluate.SCANNER_NAME}: {len(custom_run.files)} files, "
                     f"{len(custom_run.findings)} findings")
        all_findings.extend(_refused_file_findings(custom_evaluate.SCANNER_NAME, refused, project_root))

    # Every path leaves the scan in POSIX form, on Windows too, before anything
    # compares one: the ignore filter below, the stand-down passes, which key on
    # the path, and every report format.
    if _BACKSLASH_PATHS:
        all_scanned_files = _posix_paths(all_findings, all_scanned_files)
    if machine:
        all_scanned_files = _absolute_paths(all_findings, all_scanned_files, project_root)
        from agent_audit_kit.rule_owners import rules_named_by

        named = rules_named_by(reg.scan_fn.__module__ for reg in registry)
        custom_ids = {r.rule_id for r in wanted_custom}
        result.rules_evaluated = len(active_rules & (named | custom_ids | {f.rule_id for f in all_findings}))

    # Apply global ignore_paths filter. Historically ignore_paths was
    # threaded only into secret_exposure (the only scanner that took
    # the kwarg); other scanners surfaced findings from explicitly
    # excluded directories. Centralising here means every scanner
    # honours the flag without each one re-implementing the path check.
    ignore_path_prefixes = tuple(p.rstrip("/") for p in (ignore_paths or []) if p)

    def _is_ignored(file_path: str) -> bool:
        if not ignore_path_prefixes:
            return False
        # Normalise leading "./" so callers can pass either form.
        normalised = file_path[2:] if file_path.startswith("./") else file_path
        return any(
            normalised == prefix or normalised.startswith(prefix + "/")
            for prefix in ignore_path_prefixes
        )

    # Each path is judged once, however many modules read it.
    ignored = {f for f in set().union(*read_by.values()) if _is_ignored(_posix(f) if _BACKSLASH_PATHS else f)}
    result.modules_read = frozenset(module for module, files in read_by.items() if not files <= ignored)

    kept: list[Finding] = []
    for finding in all_findings:
        if finding.rule_id not in active_rules and finding.rule_id != SCANNER_FAIL_RULE_ID:
            continue
        if _is_ignored(finding.file_path or ""):
            continue
        if drop is not None and drop(finding):
            continue
        kept.append(finding)

    # A secret or personal number in a test or fixture file is reported one level
    # lower, after the stand-down passes, which compare severities and evidence.
    from agent_audit_kit.scanners._test_paths import lower_in_tests

    result.findings.extend(
        lower_in_tests(
            _drop_env_literals_mcp_003_reports(
                _drop_known_vulns_a_rule_reports(
                    _drop_table_findings_the_feed_reports(
                        _drop_launches_supply_chain_reports(_drop_covered_composition_findings(kept))
                    )
                )
            )
        )
    )

    result.files_scanned = len(all_scanned_files)
    # Counted from the files a scanner read, not from a walk of the tree, so the
    # no-agent-surface notice states what this scan read and costs nothing extra.
    result.agent_surface_files = count_agent_surfaces(
        p for p in all_scanned_files if not _is_ignored(p)
    )
    if machine:
        # Every file a user or system row names is an agent surface by the table's
        # own definition, whatever its path looks like (`Code/User/settings.json`);
        # the launcher caches and extension folders a machine scan also reads are not.
        from agent_audit_kit.surfaces import host_files

        host = {loc.path.as_posix() for loc in host_files(user=True, system=True)}
        result.agent_surface_files = len({p for p in all_scanned_files if p in host and not _is_ignored(p)})
    result.data_feeds = _data_feeds(max_feed_age_days)
    result.scan_duration_ms = (time.monotonic() - start) * 1000
    _log(f"Scan complete: {result.files_scanned} files, {len(result.findings)} findings in {result.scan_duration_ms:.0f}ms")

    return result


def _data_feeds(max_age_days: int | None = None) -> dict[str, dict[str, str]]:
    """Which copy of each offline data feed the scan read, and when it was built.

    A scan's verdict on a known-malicious release depends on the feed's age as
    much as on the project, so every report says which feed it used, and, for
    the malicious-release and advisory feeds, how old it is and whether that is
    older than `max_age_days` (`ageDays`, `stale`; see
    `malicious_feed.feed_staleness`). A feed that cannot be read is reported as
    such rather than failing the scan, and counts as stale. Nothing here reads
    the network.
    """
    from agent_audit_kit import advisory_feed, malicious_feed
    from agent_audit_kit.scanners import runtime_advisories

    limit = malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS if max_age_days is None else max_age_days
    aged = {key for key, _noun, _missed in malicious_feed.STALE_CHECKED_FEEDS}
    feeds: dict[str, dict[str, str]] = {}
    for name, summary in (
        ("maliciousReleases", malicious_feed.feed_summary),
        ("knownVulnerabilities", advisory_feed.feed_summary),
        ("runtimeAdvisories", runtime_advisories.advisories_summary),
    ):
        try:
            feeds[name] = summary()
        except (OSError, ValueError) as exc:
            feeds[name] = {"error": f"{type(exc).__name__}: {exc}"}
        if name in aged:
            feeds[name].update(malicious_feed.feed_staleness(feeds[name], limit))
    return feeds


class _Cover:
    """The highest severity covering each key, as the stand-down passes below count it.

    A pass drops a finding when another rule's finding covers it at or above its
    severity. A rule held out of the gate (`rules/gating.py`, or a custom rule
    with `gating: false`) still reports, but its finding fails no build, so it
    may stand down only a finding that fails no build either: AAK-MCP-003 held
    must not take AAK-SECRET-007's gate on the same literal with it. Each key
    therefore keeps two levels, one from every covering finding and one from the
    gating ones alone, and a gating finding is measured against the second.
    """

    def __init__(self) -> None:
        self._every: dict[Any, int] = {}
        self._gating: dict[Any, int] = {}
        self._gates: dict[str, bool] = {}

    def gates(self, rule_id: str) -> bool:
        if rule_id not in self._gates:
            from agent_audit_kit.rules.gating import gates_build

            self._gates[rule_id] = gates_build(rule_id)
        return self._gates[rule_id]

    def add(self, key: Any, finding: Finding, rank: int | None = None) -> None:
        level = finding.severity.numeric() if rank is None else rank
        if level > self._every.get(key, 0):
            self._every[key] = level
        if self.gates(finding.rule_id) and level > self._gating.get(key, 0):
            self._gating[key] = level

    def level(self, key: Any, finding: Finding) -> int:
        """How high `key` is covered for `finding`: by gating findings alone when it gates."""
        return (self._gating if self.gates(finding.rule_id) else self._every).get(key, 0)

    def __bool__(self) -> bool:
        return bool(self._every)


def _drop_covered_composition_findings(findings: list[Finding]) -> list[Finding]:
    """Stand a composition finding down when another rule already covers a component.

    `AAK-COMPOSE-001` only earns its place by reporting a chain whose components
    each pass every rule that inspects them alone. The moment one of those
    components is independently reported at the same priority, the chain is no
    longer invisible, and reporting it again turns one problem into two entries
    pointing at the same files. A composition pass that double-reports is worse
    than no composition pass at all.

    This runs on the assembled finding list because that is the only place the
    answer exists: a scanner sees `(project_root)` and nothing of what its peers
    found, and re-deriving every rule's predicate inside the composition scanner
    would be a second copy of the whole registry.

    Suppression is by severity, not by presence. "Any finding at all on the node"
    is the tempting rule and it is wrong: `AAK-MCP-ATTEST-001` (MEDIUM) fires on
    virtually every MCP config, so presence-suppression would make every
    MCP-server chain permanently unreportable while the guard still looked
    correct. A component is treated as already covered only when it carries a
    finding at or above the composition finding's own severity -- which is what
    `AAK-TRANSPORT-001` (CRITICAL), `AAK-AGENT-COMPOSE-001` (HIGH) and
    `AAK-TOXICFLOW-001` (HIGH) do, and what attestation, OAuth-metadata
    hygiene and `AAK-MCP-001` from the config alone (INFO) do not. `aak scan
    --live` raises `AAK-MCP-001` to CRITICAL for a server it listed with no
    credential sent and runs this pass again, so that server is covered. Component identity comes from `composition.suppression_keys`,
    which knows a `SKILL.md` is one artifact while an MCP config holds many.
    """
    composition = [f for f in findings if f.category is Category.COMPOSITION]
    if not composition:
        return findings

    try:
        from agent_audit_kit.scanners.composition import covering_keys, suppression_keys
    except ImportError:  # pragma: no cover - scanner is optional
        return findings

    # key -> highest severity any non-composition rule reported on it (`_Cover`)
    covered = _Cover()
    for f in findings:
        if f.category is Category.COMPOSITION:
            continue
        for key in covering_keys(f.file_path or "", f.line_number):
            covered.add(key, f)

    if not covered:
        return findings

    def _is_covered(finding: Finding) -> bool:
        own = finding.severity.numeric()
        return any(covered.level(k, finding) >= own for k in suppression_keys(finding))

    return [
        f for f in findings
        if f.category is not Category.COMPOSITION or not _is_covered(f)
    ]


def _drop_known_vulns_a_rule_reports(findings: list[Finding]) -> list[Finding]:
    """Stand AAK-KNOWN-VULN-001 and -002 down where another rule reports their advisory's CVEs.

    The advisory feed and the hand-written version pins overlap: on 2026-10-29,
    82 of the 134 pin-table rows named a CVE that OSV also lists for the pinned
    package, and so did seven of the pins kept beside a code check (langchain-core,
    mcp, @modelcontextprotocol/sdk and others). A pin is a judgement someone read
    the advisory for, so where one reports the flaw, its finding stands.

    Which files a pin reads differs by pin: the pin table reads the root's
    manifests and lockfiles plus requirements files anywhere, other pins search
    the tree, and none reads a site-packages directory. A list of the CVEs the
    pins carry, built at import, would also drop the findings no pin makes (a
    lockfile below the root, an installed dist-info), so this compares findings:
    an AAK-KNOWN-VULN-001 finding is dropped when every CVE id it names
    (`known_vulns.evidence_cves`) is in another rule's finding on the same line of
    the same file, the declaration or lockfile entry a version pin points at too,
    at or above its own severity, which as in the passes above keeps a
    `--severity` floor from hiding the flaw. It runs after the `--rules`,
    `--exclude-rules` and `ignore_paths` filter, so it stands down only for a
    finding that is going to be reported. An advisory without a CVE id is matched
    by its GHSA id instead (`known_vulns.evidence_ids`), which a pin names in its
    `incident_references`: LiteLLM published its advisories of 16 to 18 Dec 2026
    on its own repository, none with a CVE id. A range
    that names several advisories of which only some are pinned, a range that
    counts advisories it does not name, and a finding whose CVE a rule cites for a
    finding on another line (a configuration check says nothing about the version
    a lockfile resolves) are kept.
    The scanner's module is imported here under the registry's rule: when it does
    not load, it reported nothing, and every scan goes on.

    AAK-KNOWN-VULN-002, the same feed's records matched to what a project
    launches, and AAK-KNOWN-VULN-003, a launch that pins no release of a package
    with an advisory, name their advisory's CVE ids the same way and stand down the
    same way. No feed rule counts as another here: two findings that only the feed
    made would stand each other down, and the flaw would go unreported.

    The feed's file has no LOW level, so a record CVSS 3.x scores below 4.0 comes
    back MEDIUM, and through 0.7.16 the finding carried it, so a LOW pin on its CVE
    reported the flaw a second time beside it. A finding on an advisory its source
    rates LOW is now LOW (`advisory_feed.Advisory.level`), so the pin's LOW finding
    stands it down by its severity alone. A MEDIUM feed finding whose every
    advisory scores below 4.0 and none is KEV-listed (`known_vulns.evidence_scores_low`)
    still counts as LOW here, the 18 Dec 2026 rule, which a finding made by this
    release no longer needs. A `--severity medium` floor hides such a flaw, as it
    hides every LOW finding. A record with no score or rating keeps its MEDIUM: the
    feed's guess, not a LOW rating.

    An AAK-KNOWN-VULN-001 or -003 finding names every advisory that lists one
    release in one place (`known_vulns`, "One finding per release and place"), so
    the comparison is made advisory by advisory on the finding's `FeedGroup`
    (`known_vulns.feed_group`): an advisory a pin reports leaves the finding, which
    is written again from the rest at their highest level, and dropped when none is
    left. Judged as one, a finding naming a pinned CRITICAL and an unpinned MEDIUM
    advisory would report the CRITICAL a second time, beside its pin. A finding
    without a group (one rebuilt by `dataclasses.replace`, or -002's) is judged by
    its evidence, as one.
    """
    try:
        from agent_audit_kit.scanners.known_vulns import RULE, evidence_ids, evidence_scores_low, feed_group
    except ImportError:
        return findings
    feed_rules = {RULE, "AAK-KNOWN-VULN-002", "AAK-KNOWN-VULN-003"}

    reported = _Cover()
    for f in findings:
        if f.rule_id in feed_rules or f.line_number is None:
            continue
        for ident in (*f.cve_references, *(i for i in f.incident_references if i.startswith("GHSA-"))):
            reported.add((f.file_path, f.line_number, ident), f)
    if not reported:
        return findings

    def _covered(f: Finding, ids: frozenset[str], level: int) -> bool:
        return bool(ids) and all(reported.level((f.file_path, f.line_number, ident), f) >= level for ident in ids)

    kept: list[Finding] = []
    for f in findings:
        if f.rule_id in feed_rules and f.line_number is not None:
            group = feed_group(f)
            if group is not None:
                # One finding names every advisory of a release: each leaves it on its own terms.
                narrowed = group.without(f, lambda part: _covered(f, part.ids, part.rank))
                if narrowed is not None:
                    kept.append(narrowed)
                continue
            level = f.severity.numeric()
            if f.severity is Severity.MEDIUM and evidence_scores_low(f.evidence):
                level = Severity.LOW.numeric()
            if _covered(f, evidence_ids(f.evidence), level):
                continue
        kept.append(f)
    return kept


def _drop_env_literals_mcp_003_reports(findings: list[Finding]) -> list[Finding]:
    """Stand AAK-SECRET-007 down on a server's env literal AAK-MCP-003 reports in
    the same file.

    Both rules read the `env` block of each server in an MCP config and report a
    literal under a secret-looking name, with the same evidence,
    `Server '<name>' env.<KEY> = (hardcoded value)`. AAK-SECRET-007 skips the root
    `.mcp.json` by name, but AAK-MCP-003 reads every config of
    `discovery.MCP_SERVER_CONFIGS` and each other client's map, so one literal in
    `.cursor/mcp.json` or `.vscode/mcp.json` came back as a HIGH and a MEDIUM.
    AAK-SECRET-007 keeps what AAK-MCP-003 does not report: a literal it takes for a
    setting or a dummy (under six characters, a placeholder word, a `_TOKENS` name),
    and the JSON files AAK-MCP-003 does not read (a `servers.json` holding an
    `mcpServers` map). A literal is the same when the file and the whole evidence
    match; the line is not part of the key, though both rules now place each literal
    on its own server's line. As in
    the passes above, it runs after the `--rules`,
    `--exclude-rules` and `ignore_paths` filter and stands down only for a finding at
    or above its own severity, so `--rules AAK-SECRET-007` still reports every
    literal. AAK-MCP-003 carries the same `aak fix` recipe, so the rewrite stays on
    offer where AAK-SECRET-007 stood down.
    """
    if not any(f.rule_id == "AAK-SECRET-007" for f in findings):
        return findings

    def _file(finding: Finding) -> str:
        return (finding.file_path or "").replace("\\", "/")

    reported = _Cover()
    for f in findings:
        if f.rule_id == "AAK-MCP-003":
            reported.add((_file(f), f.evidence), f)
    if not reported:
        return findings
    return [
        f for f in findings
        if f.rule_id != "AAK-SECRET-007" or reported.level((_file(f), f.evidence), f) < f.severity.numeric()
    ]


def _drop_table_findings_the_feed_reports(findings: list[Finding]) -> list[Finding]:
    """Stand AAK-SUPPLY-002 and -006 down on a release AAK-MALICIOUS-RELEASE-001
    reports in the same file.

    The fixed table those two rules read and the malicious-release feed both list
    the axios releases of 2026-03-31 and plain-crypto-js, so one lockfile entry came
    back as a HIGH and a CRITICAL. The table stays, since older clients download it
    and a run with `--rules AAK-SUPPLY-002` or a feed copy that lacks the release
    still needs an answer, so this compares findings, as the passes above do: a table
    finding is dropped when its package and version (`supply_chain.table_release`)
    are what a feed finding in the same file names
    (`malicious_releases.listed_release`), at or above its own severity. The line is
    no key: AAK-SUPPLY-002 points at the first line naming the package and the feed
    finding at the resolved entry. It runs after the `--rules`, `--exclude-rules` and
    `ignore_paths` filter, so it stands down only for a finding that is going to be
    reported. A typosquat finding names no release and stays. A finding on a git
    reference to a listed commit names the dependency it installs, with no version
    (`listed_release`): whatever version the lockfile records for it, the dependency
    is the listed commit, so a table finding on that dependency in the file stands
    down as for a package match.
    """
    tabled = {"AAK-SUPPLY-002", "AAK-SUPPLY-006"}
    if not any(f.rule_id in tabled for f in findings):
        return findings
    try:
        from agent_audit_kit.scanners.malicious_releases import listed_release
    except ImportError:
        return findings
    from agent_audit_kit.scanners.supply_chain import table_release

    reported = _Cover()
    for f in findings:
        listed = listed_release(f.evidence) if f.rule_id == "AAK-MALICIOUS-RELEASE-001" else None
        if listed is not None:
            reported.add((f.file_path, listed[0].lower(), listed[1]), f)
    if not reported:
        return findings

    def _reported(finding: Finding) -> bool:
        release = table_release(finding.evidence)
        if release is None:
            return False
        name, own = release[0].lower(), finding.severity.numeric()
        return any(reported.level((finding.file_path, name, version), finding) >= own
                   for version in (release[1], None))

    return [f for f in findings if f.rule_id not in tabled or not _reported(f)]


def _drop_launches_supply_chain_reports(findings: list[Finding]) -> list[Finding]:
    """Stand AAK-MCP-007 down on a launch AAK-SUPPLY-001 reports in the same run,
    and both down on one AAK-MALICIOUS-RELEASE-002 reports.

    Both rules report one fact, a server launch that fetches a package without
    pinning it (`npx -y pkg`, `uvx pkg`). AAK-SUPPLY-001 reads the launcher's
    grammar and judges the package spec; AAK-MCP-007 is the older reading,
    every argument without an `@`. On a config both read, one fix came back
    as two findings at two severities.

    The answer needs the assembled list, as the composition pass above does: a
    scanner sees neither its peers' findings nor the active rule set. Dropping
    AAK-MCP-007 at its source would take it from a user who runs `--rules
    AAK-MCP-007` or excludes AAK-SUPPLY-001. Here it runs after the `--rules`,
    `--exclude-rules` and `ignore_paths` filter, so AAK-MCP-007 stands down
    only for an AAK-SUPPLY-001 finding that is going to be reported.
    `scan --diff` keeps or drops a whole file, and both findings sit in the
    same one, so it cannot split the pair either. Dropping adds no result and
    leaves AAK-SUPPLY-001's fingerprints alone (SARIF fingerprints read neither
    the evidence nor the severity), so a baseline diff shows the AAK-MCP-007
    entry resolved while AAK-SUPPLY-001 still reports the launch.

    A launch is the same when the file and the `Server '<name>' arg: <spec>`
    head of the evidence match (`_launchers.launch_subject`). The line is no
    key: both rules point at the first line holding the spec, so two servers
    launching one package share it. AAK-MCP-007 keeps every finding
    AAK-SUPPLY-001 does not match, which covers the configs it alone reads
    (any `*mcp*.json` outside `discovery.MCP_SERVER_CONFIGS`, such as
    `.claude/mcp.json` or one below the root) and arguments AAK-SUPPLY-001
    does not judge as a package. Both read every path of that list, so a launch
    there gets the same verdict in each: `.windsurf/mcp.json`, `.roo/mcp.json`
    and `.kiro/mcp.json` were read by AAK-MCP-007 alone, and the AAK-MCP-007
    finding stood where `.mcp.json` got AAK-SUPPLY-001.

    As in the composition pass, it stands down only for a finding at or above
    its own severity, so the `--severity` floor can never hide a launch that
    AAK-MCP-007 alone would have shown.

    AAK-MALICIOUS-RELEASE-002 reports the same unpinned launch once more, when
    the malicious-release feed lists a release of the package: the fix is the
    same pin, and the finding says which releases to keep out. Both AAK-MCP-007
    and AAK-SUPPLY-001 stand down for it, on the same terms. Its evidence opens
    with the launch's `Server '<name>' arg: <spec>` head and goes on in prose,
    so a launch is the same when that evidence starts with the subject the
    other rule's evidence gives (`_launchers.names_launch`). A launch that is
    not an entry of a top-level server map gets no head, and both findings stay.
    AAK-KNOWN-VULN-003, the same unpinned launch of a package an advisory lists,
    opens its evidence the same way and stands both down the same way.
    """
    from agent_audit_kit.scanners._launchers import launch_subject, names_launch

    def _file(finding: Finding) -> str:
        return (finding.file_path or "").replace("\\", "/")

    reported = _Cover()
    unpinned: dict[str, list[tuple[str, int, bool]]] = {}
    for f in findings:
        if f.rule_id in _UNPINNED_LAUNCH_RULES:
            unpinned.setdefault(_file(f), []).append((f.evidence, f.severity.numeric(), reported.gates(f.rule_id)))
        elif f.rule_id == "AAK-SUPPLY-001":
            subject = launch_subject(f.evidence)
            if subject is not None:
                reported.add((_file(f), subject), f)
    if not reported and not unpinned:
        return findings

    def _reported(finding: Finding) -> bool:
        subject = launch_subject(finding.evidence)
        if subject is None:
            return False
        own = finding.severity.numeric()
        if finding.rule_id == "AAK-MCP-007" and reported.level((_file(finding), subject), finding) >= own:
            return True
        gating = reported.gates(finding.rule_id)
        return any(rank >= own and (gates or not gating) and names_launch(evidence, subject)
                   for evidence, rank, gates in unpinned.get(_file(finding), ()))

    return [f for f in findings if f.rule_id not in _LAUNCH_DUPLICATES or not _reported(f)]


# The rules `_drop_launches_supply_chain_reports` may stand down.
_LAUNCH_DUPLICATES = frozenset({"AAK-MCP-007", "AAK-SUPPLY-001"})
# The rules that report an unpinned launch with a reason, and open their evidence
# with its `launch_head`: a listed malicious release, an open advisory.
_UNPINNED_LAUNCH_RULES = frozenset({"AAK-MALICIOUS-RELEASE-002", "AAK-KNOWN-VULN-003"})
