"""Org policy: loading, the floor a repository cannot loosen, severity overrides,
provenance, and the one network use (agent_audit_kit/policy/, commands/_policy_scan.py).

The repository is the adversary here: its `.agent-audit-kit.yml` and its flags in
a CI file can try to loosen what the platform team's policy sets, and each test
of the floor gives it a way to try. The policy file itself is read as untrusted
input too: capped, parsed by the bounded YAML reader, one level only.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.policy import PolicyError, PolicyRefused, PolicySource, chosen_source, load_policy
from agent_audit_kit.policy import fetch as policy_fetch
from agent_audit_kit.policy.overrides import apply_severity_overrides
from agent_audit_kit.policy.source import cache_path, parse_source
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
SCHEMA = REPO / "schema" / "policy-v1.schema.json"
FIXTURE_POLICY = REPO / "tests" / "fixtures" / "org_policy" / "policy.yml"
EXAMPLE = REPO / "examples" / "vulnerable-configs" / "01-no-auth-remote"


def _write_policy(path: Path, **body: Any) -> Path:
    path.write_text(yaml.safe_dump({"schemaVersion": "policy-v1", "name": "acme", **body}), encoding="utf-8")
    return path


def _project(tmp_path: Path, config: dict[str, Any] | None = None) -> Path:
    """The no-auth example, with a config: AAK-TRANSPORT-001 (CRITICAL) and AAK-MCP-009
    (HIGH) among others, and AAK-MCP-001 at INFO, which `--severity info` shows."""
    root = tmp_path / "project"
    shutil.copytree(EXAMPLE, root)
    if config is not None:
        (root / ".agent-audit-kit.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    return root


def _scan(runner: CliRunner, *args: str, env: dict[str, str] | None = None) -> Any:
    return runner.invoke(cli, ["scan", *args], env=env, catch_exceptions=False)


def _json(result: Any) -> dict[str, Any]:
    return json.loads(result.stdout)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the policy code opened a connection")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# --- The file -----------------------------------------------------------------------------


def test_the_fixture_and_the_docs_policies_match_the_json_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    howto = (REPO / "docs" / "how-to" / "org-policy.md").read_text(encoding="utf-8")
    example = yaml.safe_load(howto.split("```yaml\n", 1)[1].split("```", 1)[0])
    for document in (yaml.safe_load(FIXTURE_POLICY.read_text(encoding="utf-8")), example):
        jsonschema.validate(document, schema)
    load_policy(PolicySource("p", "--org-policy", path=FIXTURE_POLICY))


def test_the_schema_and_the_parser_name_the_same_keys() -> None:
    from agent_audit_kit.policy import model

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert set(schema["properties"]) == model._TOP_KEYS
    assert set(schema["$defs"]["floor"]["properties"]) == model._FLOOR_KEYS
    assert set(schema["$defs"]["floor"]["properties"]["waivers"]["properties"]) == model._WAIVER_KEYS


@pytest.mark.parametrize("body, message", [
    ({"extends": "other.yml"}, "one level only"),
    ({"floor": {"fail-on": "sometimes"}}, "fail-on must be one of"),
    ({"floor": {"waivers": {"require-owner": True}}}, "already needs an owner"),
    ({"floor": {"max-feed-age": 0}}, "1 or more"),
    ({"defaults": {"custom-rules": ["r.yml"]}}, "resolve inside the scanned repository"),
    ({"defaults": {"no-such-key": 1}}, "not a key of .agent-audit-kit.yml"),
    ({"servers": {"deny": ["regex:.*"]}}, "not a kind"),
    ({"servers": {"deny": ["npm:[ab]c"]}}, "character classes"),
    ({"hosts": {"deny": [f"h{i}.example" for i in range(1001)]}}, "at most 1,000"),
    ({"severity-overrides": {"AAK-MCP-001": "urgent"}}, "must map to one of"),
], ids=["extends", "fail-on", "require-owner", "max-feed-age", "custom-rules", "unknown-default", "kind",
        "class", "over-cap", "severity"])
def test_a_policy_it_cannot_use_is_refused(tmp_path: Path, body: dict[str, Any], message: str) -> None:
    path = _write_policy(tmp_path / "p.yml", **body)
    with pytest.raises(PolicyError, match=message):
        load_policy(PolicySource("p.yml", "--org-policy", path=path))


def test_the_schema_version_is_required(tmp_path: Path) -> None:
    path = tmp_path / "p.yml"
    path.write_text("schema: aak-policy/1\nname: x\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="schemaVersion"):
        load_policy(PolicySource("p.yml", "--org-policy", path=path))


def test_a_file_over_a_megabyte_is_refused_not_read(tmp_path: Path) -> None:
    path = tmp_path / "p.yml"
    path.write_text("schemaVersion: policy-v1\nname: x\n" + "#" * 1_000_001, encoding="utf-8")
    with pytest.raises(PolicyRefused, match="1,000,000"):
        load_policy(PolicySource("p.yml", "--org-policy", path=path))


def test_an_alias_bomb_is_refused_by_the_bounded_reader(tmp_path: Path) -> None:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 9)]
    path = tmp_path / "p.yml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(PolicyRefused):
        load_policy(PolicySource("p.yml", "--org-policy", path=path))


def test_unknown_rule_ids_are_kept_for_validate_and_the_scan_warning(tmp_path: Path) -> None:
    path = _write_policy(tmp_path / "p.yml", floor={"locked-rules": ["AAK-NO-SUCH-RULE-001", "AAK-SECRET-*"]},
                         **{"severity-overrides": {"AAK-NOPE-*": "low", "CUSTOM-ACME-001": "high"}})
    policy = load_policy(PolicySource("p.yml", "--org-policy", path=path))
    assert len(policy.unknown_rules) == 2
    assert all("NO-SUCH-RULE" in u or "NOPE" in u for u in policy.unknown_rules)


# --- Where it comes from ------------------------------------------------------------------


@pytest.mark.parametrize("value, message", [
    ("http://policies.example/p.yml#sha256=" + "a" * 64, "http:// policies are refused"),
    ("https://policies.example/p.yml", "#sha256="),
    ("https://user:pw@policies.example/p.yml#sha256=" + "a" * 64, "no credentials"),
    ("ftp://policies.example/p.yml", "refused"),
])
def test_a_url_source_must_be_https_and_pinned(value: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        parse_source(value, "--org-policy", base=Path("."))


def test_the_command_line_wins_over_the_environment_and_extends(tmp_path: Path) -> None:
    config = {"extends": "team.yml"}
    source, notes = chosen_source("cli.yml", config, project_root=tmp_path, config_path=None,
                                  environ={"AAK_ORG_POLICY": "env.yml"})
    assert source is not None and source.text == "cli.yml" and source.origin == "--org-policy"
    assert "extends: team.yml is ignored" in notes[0]
    source, _ = chosen_source(None, config, project_root=tmp_path, config_path=None,
                              environ={"AAK_ORG_POLICY": "env.yml"})
    assert source is not None and source.origin == "AAK_ORG_POLICY"
    source, notes = chosen_source(None, config, project_root=tmp_path, config_path=None, environ={})
    assert source is not None and source.origin == "extends" and source.path == tmp_path / "team.yml"
    assert notes == []


def test_extends_cannot_leave_the_project(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    for target in ("../outside.yml", str(tmp_path / "outside.yml"), "sub/../../outside.yml"):
        with pytest.raises(PolicyError, match="outside the scanned project"):
            chosen_source(None, {"extends": target}, project_root=root, config_path=None, environ={})
    # A repository's `~` is not the runner's home: it names a folder inside the project.
    source, _ = chosen_source(None, {"extends": "~/.ssh/id_rsa"}, project_root=root, config_path=None, environ={})
    assert source is not None and source.path == root / "~" / ".ssh" / "id_rsa"


def test_extends_naming_the_config_itself_cannot_loop(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, {"extends": ".agent-audit-kit.yml"})
    result = _scan(split_runner, str(root), "--fail-on", "none", env={"AAK_ORG_POLICY": ""})
    assert result.exit_code == 2
    assert "one level only" in result.stderr


def test_a_policy_that_extends_another_is_refused_before_any_second_read(tmp_path: Path) -> None:
    second = _write_policy(tmp_path / "second.yml")
    first = _write_policy(tmp_path / "first.yml", extends=str(second))
    with pytest.raises(PolicyError, match="one level only"):
        load_policy(PolicySource("first.yml", "--org-policy", path=first))


# --- The download -------------------------------------------------------------------------


def test_a_url_is_fetched_only_with_the_flag(tmp_path: Path, no_network: None) -> None:
    source = parse_source("https://policies.example/p.yml#sha256=" + "a" * 64, "--org-policy", base=tmp_path)
    with pytest.raises(PolicyError, match="--allow-policy-fetch"):
        load_policy(source)


def test_a_cached_copy_is_read_offline_without_the_flag(tmp_path: Path, no_network: None) -> None:
    body = b"schemaVersion: policy-v1\nname: cached\n"
    digest = hashlib.sha256(body).hexdigest()
    cache_path(digest).parent.mkdir(parents=True)
    cache_path(digest).write_bytes(body)
    policy = load_policy(parse_source(f"https://p.example/x.yml?token=s3cret#sha256={digest}", "--org-policy",
                                      base=tmp_path))
    assert policy.name == "cached" and policy.sha256 == digest
    assert policy.source == "https://p.example/x.yml"  # never the query


def test_a_cached_copy_whose_hash_differs_is_not_used(tmp_path: Path, no_network: None) -> None:
    digest = "b" * 64
    cache_path(digest).parent.mkdir(parents=True)
    cache_path(digest).write_bytes(b"schemaVersion: policy-v1\nname: swapped\n")
    with pytest.raises(PolicyError, match="--allow-policy-fetch"):
        load_policy(parse_source(f"https://p.example/x.yml#sha256={digest}", "--org-policy", base=tmp_path))


class _Handler(http.server.BaseHTTPRequestHandler):
    body = b""
    location = ""

    def do_GET(self) -> None:  # noqa: N802 — http.server's name
        if self.location:
            self.send_response(302)
            self.send_header("Location", self.location)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args: object) -> None:
        return


@pytest.fixture
def https_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[int, type[_Handler]]]:
    """A local https server with a self-signed certificate, trusted by the fetch
    through its `_context` seam, and loopback accepted through `ACCEPTED_CLASSES`."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command to make a certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True)
    handler = type("Handler", (_Handler,), {})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(policy_fetch, "_context", lambda: ssl.create_default_context(cafile=str(cert)))
    monkeypatch.setattr(policy_fetch, "ACCEPTED_CLASSES", frozenset({"public", "loopback"}))
    try:
        yield server.server_address[1], handler
    finally:
        server.shutdown()
        server.server_close()


def test_a_pinned_url_is_fetched_checked_and_cached(
    tmp_path: Path, https_server: tuple[int, type[_Handler]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    port, handler = https_server
    handler.body = b"schemaVersion: policy-v1\nname: fetched\n"
    digest = hashlib.sha256(handler.body).hexdigest()
    url = f"https://127.0.0.1:{port}/policy.yml#sha256={digest}"
    policy = load_policy(parse_source(url, "--org-policy", base=tmp_path), allow_fetch=True)
    assert policy.name == "fetched"
    assert cache_path(digest).read_bytes() == handler.body
    handler.body = b"schemaVersion: policy-v1\nname: changed\n"
    with pytest.raises(PolicyError, match="not the"):
        load_policy(parse_source(f"https://127.0.0.1:{port}/p.yml#sha256={'c' * 64}", "--org-policy",
                                 base=tmp_path), allow_fetch=True)


def test_a_redirect_to_http_is_refused(tmp_path: Path, https_server: tuple[int, type[_Handler]]) -> None:
    port, handler = https_server
    handler.location = "http://127.0.0.1:1/policy.yml"
    with pytest.raises(PolicyError, match="https only"):
        load_policy(parse_source(f"https://127.0.0.1:{port}/p.yml#sha256={'d' * 64}", "--org-policy",
                                 base=tmp_path), allow_fetch=True)


def test_a_response_over_the_cap_is_refused(tmp_path: Path, https_server: tuple[int, type[_Handler]]) -> None:
    port, handler = https_server
    handler.body = b"#" * (policy_fetch.MAX_BYTES + 10)
    with pytest.raises(PolicyError, match="larger than"):
        load_policy(parse_source(f"https://127.0.0.1:{port}/p.yml#sha256={'e' * 64}", "--org-policy",
                                 base=tmp_path), allow_fetch=True)


@pytest.mark.parametrize("address, kind", [
    ("127.0.0.1", "loopback"), ("10.1.2.3", "private"), ("169.254.169.254", "metadata"), ("fe80::1", "link-local"),
])
def test_only_public_addresses_are_contacted(monkeypatch: pytest.MonkeyPatch, address: str, kind: str) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *_a, **_k: [(family, socket.SOCK_STREAM, 6, "", (address, 443))])

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("connected to a refused address")

    monkeypatch.setattr(socket, "create_connection", refuse)
    with pytest.raises(PolicyError, match=f"the {kind} address"):
        policy_fetch.fetch("https://policies.example/p.yml")


# --- The floor, against a repository that tries to loosen it ------------------------------


def _floor_policy(tmp_path: Path, **floor: Any) -> Path:
    return _write_policy(tmp_path / "policy.yml", floor=floor)


@pytest.mark.parametrize("how", ["repo", "cli"])
def test_fail_on_cannot_be_loosened(tmp_path: Path, split_runner: CliRunner, how: str) -> None:
    policy = _floor_policy(tmp_path, **{"fail-on": "high"})
    root = _project(tmp_path, {"fail-on": "none"} if how == "repo" else None)
    flags = ["--fail-on", "none"] if how == "cli" else []
    result = _scan(split_runner, str(root), "--org-policy", str(policy), *flags)
    assert result.exit_code == 1
    expected = "--fail-on none raised to high" if how == "cli" else "fail-on none in .agent-audit-kit.yml raised to high"
    assert "policy acme (sha256 " in result.stderr and expected in result.stderr


@pytest.mark.parametrize("how", ["repo", "cli"])
def test_the_reporting_floor_cannot_be_raised(tmp_path: Path, split_runner: CliRunner, how: str) -> None:
    policy = _floor_policy(tmp_path, severity="medium")
    root = _project(tmp_path, {"severity": "critical"} if how == "repo" else None)
    flags = ["--severity", "critical"] if how == "cli" else []
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   *flags)
    assert _json(result)["summary"]["minSeverity"] == "medium"
    assert "critical" in result.stderr and "lowered to medium" in result.stderr


@pytest.mark.parametrize("how", ["repo", "cli"])
def test_feed_age_cannot_be_lengthened(tmp_path: Path, split_runner: CliRunner, how: str) -> None:
    policy = _floor_policy(tmp_path, **{"max-feed-age": 7, "fail-on-stale-feed": True})
    root = _project(tmp_path, {"max-feed-age": 0, "fail-on-stale-feed": False} if how == "repo" else None)
    flags = ["--max-feed-age", "0"] if how == "cli" else []
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--fail-on", "none", *flags)
    assert "max-feed-age 0" in result.stderr and "capped at 7" in result.stderr
    if how == "repo":
        assert "fail-on-stale-feed false in .agent-audit-kit.yml turned on" in result.stderr


@pytest.mark.parametrize("how", ["repo", "cli"])
def test_a_locked_rule_survives_exclusion(tmp_path: Path, split_runner: CliRunner, how: str) -> None:
    policy = _floor_policy(tmp_path, **{"locked-rules": ["AAK-MCP-001"]})
    root = _project(tmp_path, {"exclude-rules": ["AAK-MCP-001"]} if how == "repo" else None)
    flags = ["--exclude-rules", "AAK-MCP-001"] if how == "cli" else []
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   "--severity", "info", *flags)
    assert "AAK-MCP-001" in {f["ruleId"] for f in _json(result)["findings"]}
    assert "not excluded: locked" in result.stderr


def test_a_locked_rule_survives_a_rule_list_a_waiver_and_a_comment(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"locked-rules": ["AAK-MCP-*"]})
    waiver = {"rule": "AAK-MCP-001", "reason": "lab", "owner": "a@example.com", "expires": "2099-01-01"}
    root = _project(tmp_path, {"waivers": [waiver]})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   "--severity", "info", "--rules", "AAK-TRANSPORT-001")
    report = _json(result)
    assert "AAK-MCP-001" in {f["ruleId"] for f in report["findings"]}
    assert report["summary"]["suppressed"] == 0
    assert "dropped: the rule is locked" in result.stderr and "run anyway: locked" in result.stderr


def test_waivers_are_bounded(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, waivers={"max-days": 30, "forbid-rules": ["AAK-TRANSPORT-*"]})
    root = _project(tmp_path, {"waivers": [
        {"rule": "AAK-MCP-001", "reason": "lab", "owner": "a@example.com", "expires": "2099-01-01"},
        {"rule": "AAK-TRANSPORT-001", "reason": "lab", "owner": "a@example.com", "expires": "2099-01-01"},
    ]})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   "--severity", "info")
    report = _json(result)
    assert "max-days 30" in result.stderr and "named in forbid-rules" in result.stderr
    assert {f["ruleId"] for f in report["suppressedFindings"]} == {"AAK-MCP-001"}
    assert "AAK-TRANSPORT-001" in {f["ruleId"] for f in report["findings"]}


def test_ignored_paths_outside_the_allowed_globs_are_scanned(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"allowed-ignore-paths": ["vendor/**"]})
    root = _project(tmp_path, {"ignore-paths": [".mcp.json", "vendor/lib"]})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none")
    assert any(f["filePath"] == ".mcp.json" for f in _json(result)["findings"])
    assert "ignore-paths .mcp.json in .agent-audit-kit.yml scanned anyway" in result.stderr
    assert "vendor/lib" not in result.stderr


def test_the_advisory_tier_can_be_forced_visible(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"include-advisory": True})
    root = _project(tmp_path, {"include-advisory": False})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none")
    assert "AAK-MCP-ATTEST-001" in {f["ruleId"] for f in _json(result)["findings"]}
    assert "include-advisory false in .agent-audit-kit.yml turned on" in result.stderr


def test_allow_scanner_failure_can_be_forbidden(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"allow-scanner-failure": False})
    root = _project(tmp_path)
    (root / "deep.json").write_text("[" * 600 + "]" * 600, encoding="utf-8")
    (root / "mcp.json").write_text('{"mcpServers": ' + "[" * 600 + "]" * 600 + "}", encoding="utf-8")
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--fail-on", "none",
                   "--allow-scanner-failure")
    assert "--allow-scanner-failure true refused: the policy forbids it" in result.stderr
    assert result.exit_code == 1 and "INCOMPLETE" in result.stderr


def test_the_done_when_scenario(tmp_path: Path, split_runner: CliRunner) -> None:
    """AAK_ORG_POLICY set, the repository's config asks for `fail-on: none` and
    excludes AAK-TRANSPORT-001: the scan still exits 1 on AAK-TRANSPORT-001, and says
    why twice. (AAK-MCP-001, the rule this scenario first named, is INFO from the
    config alone, so it fails no build at the policy's `fail-on: high`.)"""
    policy = _floor_policy(tmp_path, **{"fail-on": "high", "locked-rules": ["AAK-TRANSPORT-001"]})
    root = _project(tmp_path, {"fail-on": "none", "exclude-rules": ["AAK-TRANSPORT-001"]})
    result = _scan(split_runner, str(root), env={"AAK_ORG_POLICY": str(policy)})
    assert result.exit_code == 1
    assert "AAK-TRANSPORT-001 [CRITICAL]" in result.stderr
    assert "fail-on none in .agent-audit-kit.yml raised to high" in result.stderr
    assert "exclude-rules AAK-TRANSPORT-001 in .agent-audit-kit.yml not excluded: locked" in result.stderr


# --- The hash a CI file pins --------------------------------------------------------------


def test_require_policy_sha256(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"fail-on": "critical"})
    digest = hashlib.sha256(policy.read_bytes()).hexdigest()
    root = _project(tmp_path)
    ok = _scan(split_runner, str(root), "--org-policy", str(policy), "--require-policy-sha256", digest.upper(),
               "--fail-on", "none")
    assert ok.exit_code == 1  # the floor raised the gate, and AAK-TRANSPORT-001 is CRITICAL
    wrong = _scan(split_runner, str(root), "--org-policy", str(policy), "--require-policy-sha256", "0" * 64)
    assert wrong.exit_code == 2 and "does not match the policy in force" in wrong.stderr
    none = _scan(split_runner, str(root), "--require-policy-sha256", digest, env={"AAK_ORG_POLICY": ""})
    assert none.exit_code == 2 and "(none)" in none.stderr


# --- Severity overrides -------------------------------------------------------------------


def _levels(result: Any) -> dict[str, tuple[str, str | None]]:
    return {f["ruleId"]: (f["severity"], f.get("originalSeverity")) for f in _json(result)["findings"]}


def test_a_repository_may_only_raise_under_a_policy(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _write_policy(tmp_path / "policy.yml")
    root = _project(tmp_path, {"severity-overrides": {"AAK-TRANSPORT-001": "info", "AAK-TRANSPORT-003": "critical"}})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   "--severity", "info")
    levels = _levels(result)
    assert levels["AAK-TRANSPORT-001"] == ("critical", None)
    assert levels["AAK-TRANSPORT-003"] == ("critical", "medium")
    assert "would lower critical" in result.stderr


def test_the_policy_can_let_a_repository_lower(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"repo-may-lower-severity": True})
    root = _project(tmp_path, {"severity-overrides": {"AAK-TRANSPORT-001": "info"}})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none",
                   "--severity", "info")
    assert _levels(result)["AAK-TRANSPORT-001"] == ("info", "critical")


def test_without_a_policy_a_repository_override_applies_as_written(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, {"severity-overrides": {"AAK-MCP-*": "low"}})
    result = _scan(split_runner, str(root), "--format", "json", "--fail-on", "none", env={"AAK_ORG_POLICY": ""})
    assert _levels(result)["AAK-MCP-009"] == ("low", "high")
    assert "policy" not in _json(result)


def test_the_policys_overrides_apply_first_and_show_in_sarif(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _write_policy(tmp_path / "policy.yml", **{"severity-overrides": {"AAK-TRANSPORT-003": "low"}})
    root = _project(tmp_path)
    sarif = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "sarif", "--fail-on", "none",
                  "--severity", "info")
    run = json.loads(sarif.stdout)["runs"][0]
    result = next(r for r in run["results"] if r["ruleId"] == "AAK-TRANSPORT-003")
    assert result["level"] == "note" and result["properties"]["originalSeverity"] == "medium"
    assert run["properties"]["policy"]["name"] == "acme"
    assert int(run["properties"]["policy"]["overrides"]) >= 1


def test_an_incomplete_runs_finding_keeps_its_severity() -> None:
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "x.json", "scanner='x' error=boom")
    gap = make_finding("AAK-LLM-002", ".mcp.json", "tool 'x' not analyzed")
    other = make_finding("AAK-MCP-001", ".mcp.json", "x")
    changed, _ = apply_severity_overrides([failure, gap, other], {"AAK-*": "high"}, {}, repo_may_lower=False)
    assert changed == 1 and other.severity == Severity.HIGH
    assert (failure.severity, gap.severity) == (Severity.INFO, Severity.INFO)
    assert failure.original_severity is None and gap.original_severity is None


def test_an_exact_id_beats_a_prefix_and_a_longer_prefix_a_shorter() -> None:
    findings: list[Finding] = [make_finding("AAK-MCP-001", ".mcp.json", "x"), make_finding("AAK-MCP-005", ".mcp.json", "x")]
    # AAK-MCP-001 is INFO in the registry, so the exact id sets a level none of the others gives.
    apply_severity_overrides(findings, {"AAK-*": "low", "AAK-MCP-*": "medium", "AAK-MCP-001": "high"}, {},
                             repo_may_lower=False)
    assert [f.severity for f in findings] == [Severity.HIGH, Severity.MEDIUM]


# --- Provenance and a refused file --------------------------------------------------------


def test_every_report_names_the_policy(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"fail-on": "high"})
    digest = hashlib.sha256(policy.read_bytes()).hexdigest()
    root = _project(tmp_path, {"fail-on": "none"})
    report = _json(_scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json"))
    assert report["policy"] == {"name": "acme", "source": str(policy), "sha256": digest, "clamps": "1", "overrides": "0"}
    console = _scan(split_runner, str(root), "--org-policy", str(policy))
    assert f"Org policy acme (sha256 {digest[:8]}" in console.stdout


def _policy_report(tmp_path: Path, runner: CliRunner, fmt: str) -> tuple[Any, str, str]:
    """A scan under a policy that clamps one setting, its `fmt` report written with
    `--extra-report`, and the policy's SHA-256."""
    policy = _floor_policy(tmp_path, **{"fail-on": "high"})
    root = _project(tmp_path, {"fail-on": "none"})
    out = tmp_path / f"report.{fmt}"
    result = _scan(runner, str(root), "--org-policy", str(policy), "--extra-report", f"{fmt}={out}")
    return result, out.read_text(encoding="utf-8"), hashlib.sha256(policy.read_bytes()).hexdigest()


def test_junit_names_the_policy_in_its_properties(tmp_path: Path, split_runner: CliRunner) -> None:
    import xml.etree.ElementTree as ET

    _result, text, digest = _policy_report(tmp_path, split_runner, "junit")
    props = {p.get("name"): p.get("value") for p in ET.fromstring(text).iter("property")}
    assert props["aak.policy.name"] == "acme" and props["aak.policy.sha256"] == digest
    assert props["aak.policy.clamps"] == "1" and props["aak.policy.overrides"] == "0"


def test_gitlab_sast_names_the_policy_in_its_scan_messages(tmp_path: Path, split_runner: CliRunner) -> None:
    _result, text, digest = _policy_report(tmp_path, split_runner, "gitlab-sast")
    messages = [m["value"] for m in json.loads(text)["scan"]["messages"]]
    assert any(m.startswith(f"Org policy acme (sha256 {digest[:8]}") for m in messages)


def test_html_names_the_policy_in_its_summary(tmp_path: Path, split_runner: CliRunner) -> None:
    _result, text, digest = _policy_report(tmp_path, split_runner, "html")
    assert (f"Run under the org policy acme (SHA-256 <code>{digest[:8]}</code>, from <code>" in text
            and "1 setting held to the policy&#x27;s floor and 0 severity overrides applied." in text)
    assert "(s)" not in text.split("Run under the org policy", 1)[1].split("</li>", 1)[0]


def test_html_policy_note_survives_a_backtick_and_hides_a_local_path() -> None:
    from agent_audit_kit.models import ScanResult
    from agent_audit_kit.output import html_report

    result = ScanResult()
    result.policy = {"name": "ac`me", "source": "/home/ci/secret/org-policy.yml", "sha256": "ab" * 32,
                     "clamps": "1", "overrides": "2"}
    note = html_report.format_results(result).split("Run under the org policy", 1)[1].split("</li>", 1)[0]
    assert note.count("<code>") == 2 and note.count("</code>") == 2
    assert "<code>abababab</code>" in note and "<code>org-policy.yml</code>" in note
    assert "/home/ci" not in note and "`" not in note


def test_csv_leaves_the_table_rectangular_and_names_the_policy_on_stderr(
    tmp_path: Path, split_runner: CliRunner,
) -> None:
    policy = _floor_policy(tmp_path, **{"fail-on": "high"})
    root = _project(tmp_path, {"fail-on": "none"})
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "csv")
    assert "Org policy acme (sha256 " in result.stderr
    assert "Org policy" not in result.stdout
    import csv
    import io

    rows = [row for row in csv.reader(io.StringIO(result.stdout)) if row]
    assert len(rows) > 1 and len({len(row) for row in rows}) == 1


def test_a_refused_policy_file_makes_the_scan_incomplete(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = tmp_path / "policy.yml"
    policy.write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    root = _project(tmp_path)
    result = _scan(split_runner, str(root), "--org-policy", str(policy), "--format", "json", "--fail-on", "none")
    assert result.exit_code == 1 and "runs without it" in result.stderr
    failures = _json(result)["scannerFailures"]
    assert any("Org policy" in f["scanner"] for f in failures)


def test_an_unknown_rule_in_the_policy_is_a_warning_in_a_scan(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _floor_policy(tmp_path, **{"locked-rules": ["AAK-NO-SUCH-001"]})
    result = _scan(split_runner, str(_project(tmp_path)), "--org-policy", str(policy), "--fail-on", "none")
    assert result.exit_code == 0 and "AAK-NO-SUCH-001 names no rule this release knows" in result.stderr


def test_stdin_checks_take_no_policy_flags(tmp_path: Path, split_runner: CliRunner) -> None:
    result = split_runner.invoke(cli, ["scan", str(tmp_path), "--stdin", "--as", ".mcp.json", "--org-policy", "p.yml"],
                                 input="{}")
    assert result.exit_code == 2 and "--org-policy" in (result.stderr or result.output)
