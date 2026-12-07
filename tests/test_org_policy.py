"""AAK-ORGPOLICY-*: the `org_policy` scanner judges servers, hosts and packages
against an org policy's allow and deny lists (agent_audit_kit/scanners/org_policy.py).

Per rule: a project it reports (`tests/fixtures/org_policy/project`), one it does
not (`clean/`), and a pair for each limitation sentence, built here: the rule
reporting one shape and not the shape its limitation names.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.policy import PolicyError, PolicySource, load_policy, parse_policy
from agent_audit_kit.policy.model import OrgPolicy
from agent_audit_kit.policy.patterns import MAX_PATTERNS
from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.scanners import org_policy

FIXTURES = Path(__file__).parent / "fixtures" / "org_policy"
PROJECT = FIXTURES / "project"
CLEAN = FIXTURES / "clean"

ORG_RULES = (
    org_policy.SERVER_DENIED, org_policy.SERVER_UNAPPROVED, org_policy.HOST_DENIED,
    org_policy.HOST_UNAPPROVED, org_policy.PACKAGE_DENIED, org_policy.PACKAGE_UNAPPROVED,
)


def _fixture_policy() -> OrgPolicy:
    return load_policy(PolicySource("policy.yml", "--org-policy", path=FIXTURES / "policy.yml"))


def _policy(**lists: object) -> OrgPolicy:
    return parse_policy({"schemaVersion": "policy-v1", "name": "test-policy", **lists}, source="p.yml", sha256="0" * 64)


def _mcp(root: Path, servers: dict[str, object], name: str = ".mcp.json") -> None:
    """A config with one server per line, the first on line 2."""
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    body = ",\n".join(f"  {json.dumps(key)}: {json.dumps(value)}" for key, value in servers.items())
    path.write_text('{"mcpServers": {\n' + body + "\n}}\n", encoding="utf-8")


def _found(root: Path, policy: OrgPolicy | None) -> list[tuple[str, str, int | None]]:
    findings, _files = org_policy.scan(root, org_policy=policy)
    return sorted((f.rule_id, f.file_path, f.line_number) for f in findings)


def _rules(root: Path, policy: OrgPolicy | None) -> set[str]:
    return {rule for rule, _path, _line in _found(root, policy)}


# --- The fixture project ------------------------------------------------------------------


def test_every_rule_reports_on_the_fixture_project() -> None:
    assert _rules(PROJECT, _fixture_policy()) == set(ORG_RULES)


def test_the_fixture_findings_name_their_lines_patterns_and_policy() -> None:
    findings, files = org_policy.scan(PROJECT, org_policy=_fixture_policy())
    assert files == {".mcp.json", "agent-card.json", "package-lock.json", "requirements.txt"}
    by_rule: dict[str, list[str]] = {}
    for finding in findings:
        assert finding.line_number, finding
        assert "fixture-policy" in finding.evidence
        by_rule.setdefault(finding.rule_id, []).append(finding.evidence)
    assert any("`npm:local-commander-agent`" in e for e in by_rule[org_policy.SERVER_DENIED])
    assert any("`*.ngrok.io`" in e and re.search(r"(?<![\w.-])agent\.ngrok\.io(?![\w.-])", e)
               for e in by_rule[org_policy.HOST_DENIED])
    assert any("event-stream 4.0.1" in e for e in by_rule[org_policy.PACKAGE_DENIED])
    assert any("litellm==1.107.0" in e for e in by_rule[org_policy.PACKAGE_DENIED])


def test_the_clean_project_reports_nothing() -> None:
    assert _found(CLEAN, _fixture_policy()) == []


def test_without_a_policy_nothing_is_read_or_reported() -> None:
    assert org_policy.scan(PROJECT) == ([], set())
    assert org_policy.scan(PROJECT, org_policy=_policy()) == ([], set())
    assert not {f.rule_id for f in run_scan(PROJECT).findings} & set(ORG_RULES)


def test_run_scan_passes_the_policy_to_the_scanner() -> None:
    result = run_scan(PROJECT, org_policy=_fixture_policy())
    assert set(ORG_RULES) <= {f.rule_id for f in result.findings}


# --- Servers ------------------------------------------------------------------------------


def test_deny_wins_over_allow(tmp_path: Path) -> None:
    _mcp(tmp_path, {"both": {"command": "npx", "args": ["-y", "@acme/tool"]}})
    policy = _policy(servers={"allow": ["npm:@acme/*"], "deny": ["name:both"]})
    assert _rules(tmp_path, policy) == {org_policy.SERVER_DENIED}


@pytest.mark.parametrize("pattern, server", [
    ("name:prod-*", {"command": "node", "args": ["x.js"]}),
    ("command:evil-launcher", {"command": "/usr/local/bin/evil-launcher.exe"}),
    ("npm:@bad/*", {"command": "npx", "args": ["-y", "@bad/thing@1.0.0"]}),
    ("pypi:bad_tool", {"command": "uvx", "args": ["Bad.Tool==2"]}),
    ("nuget:bad.server", {"command": "dnx", "args": ["Bad.Server@1.2.3", "--yes"]}),
    ("image:evil/*", {"command": "docker", "args": ["run", "-i", "docker.io/evil/mcp:1"]}),
    ("host:*.evil.example", {"url": "https://a.b.evil.example:8443/mcp"}),
    ("npm:bad-pkg", {"command": "bash", "args": ["-c", "npx -y bad-pkg"]}),
], ids=["name", "command", "npm", "pypi", "nuget", "image", "host", "npm-behind-shell"])
def test_each_identity_kind_matches(tmp_path: Path, pattern: str, server: dict[str, object]) -> None:
    _mcp(tmp_path, {"prod-server": server})
    assert _rules(tmp_path, _policy(servers={"deny": [pattern]})) == {org_policy.SERVER_DENIED}


def test_an_allow_list_reports_only_the_servers_it_does_not_name(tmp_path: Path) -> None:
    _mcp(tmp_path, {
        "ok": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]},
        "other": {"command": "npx", "args": ["-y", "some-server"]},
    })
    found = _found(tmp_path, _policy(servers={"allow": ["npm:@modelcontextprotocol/server-*"]}))
    assert found == [(org_policy.SERVER_UNAPPROVED, ".mcp.json", 3)]


def test_other_clients_dialects_are_read(tmp_path: Path) -> None:
    (tmp_path / ".zed").mkdir()
    (tmp_path / ".zed" / "settings.json").write_text(json.dumps(
        {"context_servers": {"cmd": {"command": "npx", "args": ["-y", "local-commander-agent"]}}}
    ), encoding="utf-8")
    assert _rules(tmp_path, _policy(servers={"deny": ["npm:local-commander-agent"]})) == {org_policy.SERVER_DENIED}


def test_limitation_a_wrapper_script_is_known_by_its_key_and_command_only(tmp_path: Path) -> None:
    deny = _policy(servers={"deny": ["npm:local-commander-agent"]})
    _mcp(tmp_path / "positive", {"direct": {"command": "npx", "args": ["-y", "local-commander-agent"]}})
    assert _rules(tmp_path / "positive", deny) == {org_policy.SERVER_DENIED}
    blind = tmp_path / "blind_spot"
    _mcp(blind, {"wrapped": {"command": "./run-server.sh"}})
    (blind / "run-server.sh").write_text("#!/bin/sh\nexec npx -y local-commander-agent\n", encoding="utf-8")
    assert _rules(blind, deny) == set()
    assert _rules(blind, _policy(servers={"deny": ["command:run-server.sh"]})) == {org_policy.SERVER_DENIED}


def test_limitation_a_publishers_manifest_is_not_read(tmp_path: Path) -> None:
    deny = _policy(servers={"deny": ["npm:local-commander-agent"]})
    (tmp_path / "server.json").write_text(json.dumps({
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json",
        "name": "io.github.acme/commander", "version": "1.0.0",
        "packages": [{"registryType": "npm", "identifier": "local-commander-agent", "version": "0.3.52",
                      "transport": {"type": "stdio"}}],
    }), encoding="utf-8")
    assert _rules(tmp_path, deny) == set()


def test_limitation_globs_are_not_regular_expressions(tmp_path: Path) -> None:
    _mcp(tmp_path, {"srv": {"command": "npx", "args": ["-y", "abc"]}})
    assert _rules(tmp_path, _policy(servers={"deny": ["npm:a.c"]})) == set()
    assert _rules(tmp_path, _policy(servers={"deny": ["npm:a?c"]})) == {org_policy.SERVER_DENIED}


def test_limitation_a_list_over_the_cap_is_refused_when_the_policy_loads() -> None:
    at_cap = [f"name:s{i}" for i in range(MAX_PATTERNS)]
    assert len(_policy(servers={"deny": at_cap}).servers.deny.patterns) == MAX_PATTERNS
    with pytest.raises(PolicyError, match="1,000"):
        _policy(servers={"deny": [*at_cap, "name:one-more"]})


# --- Hosts --------------------------------------------------------------------------------


def test_idna_hosts_match_written_either_way(tmp_path: Path) -> None:
    _mcp(tmp_path, {
        "unicode": {"url": "https://mcp.BÜCHER.example/mcp"},
        "punycode": {"url": "https://mcp.xn--bcher-kva.example/mcp"},
        "fullwidth": {"url": "https://ＡＰＩ.ngrok.io/mcp"},
    })
    for pattern in ("*.bücher.example", "*.xn--bcher-kva.example"):
        found = _found(tmp_path, _policy(hosts={"deny": [pattern, "*.ngrok.io"]}))
        assert [rule for rule, _p, _l in found] == [org_policy.HOST_DENIED] * 3, pattern


def test_a_wildcard_reaches_any_depth_but_not_the_domain_itself(tmp_path: Path) -> None:
    _mcp(tmp_path, {"apex": {"url": "https://ngrok.io/x"}, "deep": {"url": "https://a.b.c.ngrok.io/x"}})
    found = _found(tmp_path, _policy(hosts={"deny": ["*.ngrok.io"]}))
    assert found == [(org_policy.HOST_DENIED, ".mcp.json", 3)]


def test_a_host_allow_list_reports_other_hosts(tmp_path: Path) -> None:
    _mcp(tmp_path, {"in": {"url": "https://x.acme.internal/mcp"}, "out": {"url": "https://x.example.com/mcp"}})
    found = _found(tmp_path, _policy(hosts={"allow": ["*.acme.internal"]}))
    assert found == [(org_policy.HOST_UNAPPROVED, ".mcp.json", 3)]


def test_a_url_two_parsers_read_differently_is_approved_only_when_both_hosts_are(tmp_path: Path) -> None:
    _mcp(tmp_path, {"split": {"url": "https://x.acme.internal\\@evil.example/mcp"}})
    assert _rules(tmp_path, _policy(hosts={"allow": ["*.acme.internal"]})) == {org_policy.HOST_UNAPPROVED}
    assert _rules(tmp_path, _policy(hosts={"deny": ["evil.example"]})) == {org_policy.HOST_DENIED}


def test_server_cards_are_read(tmp_path: Path) -> None:
    (tmp_path / ".well-known" / "mcp").mkdir(parents=True)
    (tmp_path / ".well-known" / "mcp" / "server-card.json").write_text(json.dumps({
        "serverInfo": {"name": "x", "version": "1"},
        "transport": {"type": "streamable-http", "endpoint": "https://mcp.ngrok.io/mcp"},
    }), encoding="utf-8")
    assert _rules(tmp_path, _policy(hosts={"deny": ["*.ngrok.io"]})) == {org_policy.HOST_DENIED}


def test_limitation_a_host_in_an_environment_variable_or_source_is_not_read(tmp_path: Path) -> None:
    deny = _policy(hosts={"deny": ["*.ngrok.io"]})
    _mcp(tmp_path / "positive", {"t": {"url": "https://abc.ngrok.io:8443/mcp"}})
    assert _rules(tmp_path / "positive", deny) == {org_policy.HOST_DENIED}
    blind = tmp_path / "blind_spot"
    _mcp(blind, {"t": {"url": "${MCP_URL}", "env": {"MCP_URL": "https://abc.ngrok.io/mcp"}}})
    (blind / "client.py").write_text('URL = "https://abc.ngrok.io/mcp"\n', encoding="utf-8")
    assert _rules(blind, deny) == set()


# --- Packages -----------------------------------------------------------------------------


def test_a_denied_launch_is_reported_on_its_line(tmp_path: Path) -> None:
    _mcp(tmp_path, {"a": {"command": "npx", "args": ["-y", "event-stream@3.3.6"]}})
    assert _found(tmp_path, _policy(packages={"deny": ["npm:event-stream"]})) == [
        (org_policy.PACKAGE_DENIED, ".mcp.json", 2)
    ]


@pytest.mark.parametrize("declared, reported", [
    ("litellm==1.107.0", True), ("LiteLLM==1.107.0", True), ("litellm==1.107.1", False),
])
def test_a_versioned_deny_entry_matches_that_release(tmp_path: Path, declared: str, reported: bool) -> None:
    (tmp_path / "requirements.txt").write_text(declared + "\n", encoding="utf-8")
    found = _rules(tmp_path, _policy(packages={"deny": ["pypi:litellm==1.107.0"]}))
    assert found == ({org_policy.PACKAGE_DENIED} if reported else set())


def test_limitation_a_range_matches_only_an_entry_for_every_release(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("litellm>=1.100\n", encoding="utf-8")
    assert _rules(tmp_path, _policy(packages={"deny": ["pypi:litellm==1.107.0"]})) == set()
    assert _rules(tmp_path, _policy(packages={"deny": ["pypi:litellm"]})) == {org_policy.PACKAGE_DENIED}


def test_limitation_allow_entries_judge_launches_only(tmp_path: Path) -> None:
    allow = _policy(packages={"allow": ["npm:approved"]})
    (tmp_path / "requirements.txt").write_text("unlisted==1.0\n", encoding="utf-8")
    assert _rules(tmp_path, allow) == set()
    _mcp(tmp_path, {"a": {"command": "npx", "args": ["-y", "unlisted"]}, "b": {"command": "npx", "args": ["-y", "approved"]}})
    assert _found(tmp_path, allow) == [(org_policy.PACKAGE_UNAPPROVED, ".mcp.json", 2)]


def test_a_versioned_allow_entry_allows_that_release_alone(tmp_path: Path) -> None:
    allow = _policy(packages={"allow": ["pypi:mcp-server-fetch==1.2.0"]})
    _mcp(tmp_path, {"pinned": {"command": "uvx", "args": ["mcp-server-fetch==1.2.0"]},
                    "other": {"command": "uvx", "args": ["mcp-server-fetch==1.3.0"]},
                    "bare": {"command": "uvx", "args": ["mcp-server-fetch"]}})
    assert [line for _r, _p, line in _found(tmp_path, allow)] == [3, 4]


def test_limitation_a_package_entry_names_one_package() -> None:
    with pytest.raises(PolicyError, match="one package"):
        _policy(packages={"deny": ["npm:@evil/*"]})


def test_every_rule_states_its_limitations() -> None:
    for rule_id in ORG_RULES:
        rule = get_rule(rule_id)
        assert rule.limitations and "ASI04" in rule.owasp_agentic_references, rule_id
        assert "Runs only under an org policy" in rule.description, rule_id
