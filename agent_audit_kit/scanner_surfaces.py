"""Which kinds of file each scanner module reads, for the one-file fast path.

`fastpath.check_file` runs only `modules_for(kind)` on a file of that kind. The
table is keyed by the registry's module names (`engine.scanner_manifest()`), not by
a fourth field in `engine._OPTIONAL_SCANNERS`, so the registry's
`(module, display_name, kwargs_keys)` tuples keep the shape the count scripts and
tests read.

The entries were proposed by `scripts/derive_scanner_surfaces.py`, which runs every
scanner on a one-file root for each fixture file and records the kinds of the files
each one read or reported on, joined with the readers `surfaces.CLIENTS` names for
each client path. They are reviewed and committed as literals here: the script
proposes, the parity test enforces (`tests/test_scanner_surfaces.py`). A new scanner
adds its row in the same change, or `test_every_registered_module_is_declared` fails.

Imports are stdlib only.
"""

from __future__ import annotations

__all__ = ["ALL", "GENERIC_READERS", "SCANNER_SURFACES", "modules_for"]

#: Every kind but `other`: the entry of a scanner that reads every text file of
#: any kind (`secret_exposure`), so it runs on every check.
ALL: frozenset[str] = frozenset({
    "mcp-config", "agent-settings", "codex-config", "hooks", "skill", "instruction", "plugin-manifest",
    "marketplace", "agent-card", "server-card", "ide-task", "aak-config", "editor-extensions",
    "package-manifest", "lockfile", "ci-workflow", "container", "openapi", "env-file", "certificate",
    "server-config", "source-python", "source-js", "source-rust", "source-go", "source-jvm", "source-other",
    "config-file",
})

SCANNER_SURFACES: dict[str, frozenset[str]] = {
    "a2a_code": frozenset({"source-python"}),
    "a2a_protocol": frozenset({"agent-card", "config-file"}),
    "admt_documentation": frozenset({"mcp-config", "source-python"}),
    "agent_config": frozenset({"agent-settings", "codex-config", "hooks", "instruction"}),
    "agent_gates": frozenset({"agent-settings", "config-file", "hooks", "instruction", "skill", "source-python"}),
    "agent_harness_shared_state": frozenset({"source-python"}),
    "agent_permissions": frozenset({"agent-settings", "mcp-config"}),
    "agent_server_noauth": frozenset({"ci-workflow", "config-file", "container", "source-other", "source-python"}),
    "agent_trust_surface": frozenset({"agent-settings", "ci-workflow", "codex-config", "instruction"}),
    "agentic_skills": frozenset({"config-file", "plugin-manifest", "skill"}),
    "approval_parser_desync": frozenset({"source-go", "source-js", "source-python", "source-rust"}),
    "argv_toctou": frozenset({"source-js", "source-python"}),
    "codex_config": frozenset({"codex-config"}),
    "composition": frozenset({"skill"}),
    "container_image_pins": frozenset({
        "aak-config", "ci-workflow", "config-file", "container", "instruction", "lockfile", "mcp-config", "openapi",
        "package-manifest", "source-python",
    }),
    "crewai_rce_chain": frozenset({"source-python"}),
    "csharp_taint": frozenset({"source-other"}),
    "customer_ai": frozenset({"config-file", "instruction", "mcp-config", "skill", "source-python"}),
    "database_default_creds": frozenset({"container"}),
    "deepseek_v4_tool_injection": frozenset({"source-python"}),
    "denylist_sandbox": frozenset({"source-python"}),
    "dns_rebind": frozenset({"package-manifest", "source-js", "source-python"}),
    "docsgpt_transport_flip": frozenset({"config-file", "mcp-config", "package-manifest"}),
    "eu_ai_act_art15_locale": frozenset({"aak-config", "config-file"}),
    "eu_ai_act_art50": frozenset({"config-file", "instruction", "mcp-config", "skill", "source-python"}),
    "gha_hardening": frozenset({"ci-workflow"}),
    "go_taint": frozenset({"source-go"}),
    "gpt_researcher_transport_flip": frozenset({"config-file", "mcp-config", "package-manifest"}),
    "guardrail_config": frozenset({"config-file", "mcp-config"}),
    "healthcare_ai": frozenset({
        "aak-config", "agent-card", "agent-settings", "ci-workflow", "config-file", "container", "editor-extensions",
        "hooks", "ide-task", "instruction", "lockfile", "marketplace", "mcp-config", "openapi", "package-manifest",
        "plugin-manifest", "server-card", "skill",
    }),
    "hook_injection": frozenset({
        "agent-settings", "codex-config", "config-file", "hooks", "marketplace", "plugin-manifest", "skill",
    }),
    "hook_rce": frozenset({"agent-settings", "config-file", "hooks", "source-js", "source-other", "source-python"}),
    "host_versions": frozenset(),
    "ide_task_rce": frozenset({"config-file", "ide-task"}),
    "india_pii": frozenset({
        "aak-config", "agent-card", "agent-settings", "ci-workflow", "codex-config", "config-file", "container",
        "editor-extensions", "env-file", "hooks", "ide-task", "instruction", "lockfile", "marketplace", "mcp-config",
        "openapi", "package-manifest", "plugin-manifest", "server-card", "server-config", "skill", "source-go",
        "source-js", "source-jvm", "source-other", "source-python", "source-rust",
    }),
    "ipi_wild_corpus": frozenset({
        "agent-settings", "config-file", "hooks", "instruction", "marketplace", "mcp-config", "plugin-manifest",
        "server-card", "skill", "source-python",
    }),
    "jvm_mcp_sdk_pins": frozenset({"package-manifest"}),
    "jvm_taint": frozenset({"package-manifest", "source-jvm"}),
    "known_vulns": frozenset({
        "agent-settings", "codex-config", "lockfile", "mcp-config", "package-manifest", "plugin-manifest",
        "server-card",
    }),
    "known_vulns_launch": frozenset({
        "aak-config", "agent-settings", "ci-workflow", "codex-config", "config-file", "container", "instruction",
        "lockfile", "mcp-config", "openapi", "plugin-manifest", "server-card",
    }),
    "langchain_prompt_loader": frozenset({"source-python"}),
    "langchain_vuln": frozenset({"hooks", "package-manifest", "source-python"}),
    "langgraph_toolnode": frozenset({"source-python"}),
    "legal_compliance": frozenset({"package-manifest"}),
    "llm_call_shapes": frozenset({"source-python"}),
    "llm_gateway_config": frozenset({"config-file", "container"}),
    "llm_sql_rce": frozenset({"source-python"}),
    "log_injection": frozenset({"hooks", "source-python"}),
    "log_token_leak": frozenset({"source-python"}),
    "malicious_extensions": frozenset({"config-file", "editor-extensions", "package-manifest"}),
    "malicious_releases": frozenset({
        "aak-config", "agent-settings", "ci-workflow", "codex-config", "config-file", "container", "instruction",
        "lockfile", "mcp-config", "openapi", "package-manifest", "plugin-manifest", "server-card",
    }),
    "marketplace_manifest": frozenset({"marketplace", "package-manifest", "plugin-manifest"}),
    "mcp_apps_ui": frozenset({"hooks", "source-js"}),
    "mcp_atlassian": frozenset({"mcp-config", "package-manifest", "source-python"}),
    "mcp_audit_config": frozenset({"agent-settings", "codex-config", "mcp-config", "plugin-manifest", "server-card"}),
    "mcp_auth_2026": frozenset({"config-file", "hooks", "source-js", "source-python"}),
    "mcp_auth_pathtraversal": frozenset({"source-js", "source-python", "source-rust"}),
    "mcp_auth_patterns": frozenset({"hooks", "source-go", "source-js", "source-python"}),
    "mcp_authz_code": frozenset({"source-python"}),
    "mcp_browser_attach": frozenset({
        "agent-settings", "codex-config", "config-file", "mcp-config", "plugin-manifest", "server-card",
    }),
    "mcp_client_handlers": frozenset({"hooks", "source-js", "source-python"}),
    "mcp_codeexec_sandbox": frozenset({"source-js", "source-python"}),
    "mcp_config": frozenset({
        "agent-settings", "codex-config", "config-file", "mcp-config", "plugin-manifest", "server-card",
    }),
    "mcp_cve_pins_2026_07": frozenset({
        "agent-settings", "config-file", "container", "lockfile", "mcp-config", "package-manifest", "source-python",
    }),
    "mcp_db_login_auth": frozenset({"container", "server-config", "source-other", "source-python"}),
    "mcp_deprecated_features": frozenset({
        "agent-settings", "hooks", "mcp-config", "package-manifest", "source-js", "source-jvm", "source-python",
        "source-rust",
    }),
    "mcp_destination_guard": frozenset({"source-python"}),
    "mcp_env_placeholder_exfil": frozenset({"source-python"}),
    "mcp_extensions": frozenset({"package-manifest"}),
    "mcp_fhi": frozenset({"source-js", "source-python"}),
    "mcp_gateway_deploy": frozenset({"container", "mcp-config", "source-other"}),
    "mcp_header_class": frozenset({"source-python"}),
    "mcp_hidden_loader": frozenset({"source-python"}),
    "mcp_http_noauth_server": frozenset({"config-file", "container", "source-js", "source-python"}),
    "mcp_inspector_cve": frozenset({"source-js"}),
    "mcp_marketplace_fetch": frozenset({"source-js", "source-python"}),
    "mcp_meta_trust": frozenset({"config-file", "hooks", "server-config", "source-js", "source-python"}),
    "mcp_middleware": frozenset({"hooks", "source-go", "source-js", "source-python"}),
    "mcp_noauth_default": frozenset({"config-file", "source-python"}),
    "mcp_routing_desync": frozenset({"hooks", "source-go", "source-js", "source-jvm", "source-python", "source-rust"}),
    "mcp_sampling_capability": frozenset({"mcp-config", "package-manifest", "source-js", "source-python"}),
    "mcp_schema_ref_fetch": frozenset({"source-js", "source-python"}),
    "mcp_sdk_hardening": frozenset({"package-manifest", "source-js", "source-python"}),
    "mcp_server_auth": frozenset({"source-python"}),
    "mcp_server_card": frozenset({"server-card"}),
    "mcp_server_code": frozenset({"mcp-config", "source-js", "source-python"}),
    "mcp_server_results": frozenset({"hooks", "source-js", "source-python"}),
    "mcp_sidecar_http": frozenset({"hooks", "source-js", "source-python"}),
    "mcp_ssrf_toolarg": frozenset({"source-js", "source-python"}),
    "mcp_stateless_migration": frozenset({
        "aak-config", "config-file", "package-manifest", "server-config", "source-js", "source-python",
    }),
    "mcp_stdio_launcher": frozenset({"agent-settings", "codex-config", "mcp-config", "plugin-manifest", "server-card"}),
    "mcp_stdio_params": frozenset({"source-go", "source-js", "source-jvm", "source-python", "source-rust"}),
    "mcp_tasks": frozenset({"hooks", "source-js", "source-python"}),
    "mcp_tool_names": frozenset({
        "aak-config", "agent-settings", "codex-config", "config-file", "mcp-config", "plugin-manifest", "server-card",
    }),
    "mcp_tool_schema": frozenset({
        "agent-settings", "codex-config", "config-file", "marketplace", "mcp-config", "plugin-manifest",
        "server-card", "skill", "source-js", "source-python",
    }),
    "mcp_tool_unsafe_eval": frozenset({"source-python"}),
    "mcp_toolbox_hosts": frozenset({"mcp-config"}),
    "mcp_toolbox_authreq": frozenset({"config-file", "mcp-config"}),
    "mcp_toolgate_asymmetry": frozenset({"source-python"}),
    "mcp_tools_list_unbounded": frozenset({"source-js", "source-python"}),
    "mcp_transport_session_unauth": frozenset({"source-js", "source-python"}),
    "mcp_tunnel": frozenset({"ci-workflow", "config-file"}),
    "metis_pomdp": frozenset({"source-python"}),
    "model_artifacts": frozenset({"source-python"}),
    "neo4j_cve": frozenset({"hooks", "package-manifest", "source-python"}),
    "oauth_misconfig": frozenset({
        "aak-config", "agent-card", "agent-settings", "ci-workflow", "codex-config", "config-file", "container",
        "editor-extensions", "hooks", "ide-task", "instruction", "lockfile", "marketplace", "mcp-config", "openapi",
        "package-manifest", "plugin-manifest", "server-card", "source-js", "source-python",
    }),
    "oauth_surface": frozenset({"config-file", "package-manifest"}),
    "openapi_smells": frozenset({"openapi"}),
    # Reads nothing without an org policy; under one, `configured_check` passes it in.
    "org_policy": frozenset({"agent-card", "lockfile", "mcp-config", "package-manifest", "server-card"}),
    "pin_drift": frozenset({"aak-config"}),
    "placeholder_key": frozenset({"container", "env-file", "source-python"}),
    "policy_failopen": frozenset({"source-python"}),
    "policy_truncation": frozenset({"hooks", "source-js", "source-python"}),
    "pq_certs": frozenset({"certificate"}),
    "pq_kex": frozenset({"agent-settings", "ci-workflow", "container", "mcp-config", "package-manifest", "source-js"}),
    "pq_runtime": frozenset({"container", "lockfile", "package-manifest"}),
    "pq_server_config": frozenset({"server-config"}),
    "project_deal_drift": frozenset({"source-python"}),
    "prtitle_ipi": frozenset({"source-python"}),
    "quoted_shell_interp": frozenset({"hooks", "source-js", "source-python"}),
    "routines": frozenset({"instruction"}),
    "ruby_php_swift_sinks": frozenset({"package-manifest", "source-other"}),
    "runtime_advisories": frozenset({
        "ci-workflow", "config-file", "container", "lockfile", "mcp-config", "package-manifest",
    }),
    "rust_pattern_scan": frozenset({"source-js", "source-python", "source-rust"}),
    "sandbox_self_disable": frozenset({"agent-card", "config-file", "mcp-config", "server-card"}),
    "secret_exposure": ALL,
    "session_splice": frozenset({"config-file"}),
    "settings_helpers": frozenset({"agent-settings"}),
    "shared_resource_authz": frozenset({
        "aak-config", "agent-card", "agent-settings", "config-file", "hooks", "ide-task", "lockfile", "marketplace",
        "mcp-config", "package-manifest", "plugin-manifest", "server-card",
    }),
    "skill_composition": frozenset({"skill"}),
    "skill_install_names": frozenset({"config-file", "plugin-manifest", "skill"}),
    "skill_lifecycle_attribution": frozenset({"source-python"}),
    "skill_poisoning": frozenset({"skill"}),
    "skill_untrusted_exec_path": frozenset({"source-python"}),
    "social_agent_hijack": frozenset({"source-python"}),
    "splunk_mcp_config": frozenset({"mcp-config", "server-config"}),
    "ssrf_bracketed_host": frozenset({"source-js"}),
    "ssrf_patterns": frozenset({"hooks", "source-go", "source-js", "source-python", "source-rust"}),
    "ssrf_redirect": frozenset({"package-manifest", "source-js", "source-python"}),
    "ssrf_toctou": frozenset({"package-manifest", "source-python"}),
    "stainless_lineage": frozenset({"config-file", "source-js", "source-python"}),
    "startup_hooks": frozenset({"container", "lockfile", "source-python"}),
    "state_privacy": frozenset(),
    "stdio_injection": frozenset({"hooks", "package-manifest", "source-js", "source-python"}),
    "supply_chain": frozenset({
        "agent-settings", "codex-config", "config-file", "lockfile", "mcp-config", "package-manifest",
        "plugin-manifest", "server-card", "source-js",
    }),
    "taint_analysis": frozenset({"hooks", "source-js", "source-python", "source-rust"}),
    "tool_poisoning": frozenset({
        "agent-settings", "codex-config", "config-file", "marketplace", "mcp-config", "plugin-manifest",
        "server-card", "skill", "source-js", "source-python",
    }),
    "toxic_flow": frozenset({"agent-settings", "mcp-config", "source-js", "source-python"}),
    "transport_limits": frozenset({"package-manifest", "source-go", "source-js", "source-python"}),
    "transport_security": frozenset({"agent-settings", "codex-config", "mcp-config", "plugin-manifest", "server-card"}),
    # A git config is no file kind `aak check-file` takes: a full scan reads it.
    "git_config": frozenset(),
    "trust_boundary": frozenset({"agent-settings", "codex-config"}),
    "typescript_pattern_scan": frozenset({"hooks", "source-js", "source-python", "source-rust"}),
    "ufo_mobile_mcp": frozenset({
        "aak-config", "agent-card", "agent-settings", "ci-workflow", "codex-config", "config-file", "container",
        "editor-extensions", "hooks", "ide-task", "instruction", "lockfile", "marketplace", "mcp-config", "openapi",
        "package-manifest", "plugin-manifest", "server-card", "source-python",
    }),
    "vector_store_deploy": frozenset({"container"}),
    "websocket_server": frozenset({"source-js", "source-python"}),
}

#: The modules whose entry is `ALL`. A file only they read is not judged by a rule
#: of its own kind (`fastpath` says so) though their findings are still reported.
GENERIC_READERS: frozenset[str] = frozenset(m for m, kinds in SCANNER_SURFACES.items() if kinds is ALL)


def modules_for(kind: str) -> frozenset[str]:
    """The scanner modules that read a file of `kind`; empty for `other` or an unknown kind."""
    return _BY_KIND.get(kind, frozenset())


def _by_kind() -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    for module, kinds in SCANNER_SURFACES.items():
        for kind in kinds:
            out.setdefault(kind, set()).add(module)
    return {kind: frozenset(modules) for kind, modules in out.items()}


_BY_KIND = _by_kind()
