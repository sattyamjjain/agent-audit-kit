"""AAK-PQC-KEX-004 and -005: server, proxy and SSH configs that leave no post-quantum key exchange.

Each product's reader is pinned on a setting that fires and on the forms that keep the default
and stand down (a hybrid named, `auto` / `DEFAULT`, an unknown name, a template variable), with
the defaults the evidence states taken from each product's own documentation or source (see the
lane's evidence notes): OpenSSL 3.5's list starts with X25519MLKEM768, Caddy 2.10 and Go 1.24
offer it, Envoy 1.40 added it (revertible by `pqc_default_ecdh_curves`), and OpenSSH 10.0 leads
with mlkem768x25519-sha256.
"""

from __future__ import annotations

import fnmatch
import random
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import pq_server_config as m

TLS = "AAK-PQC-KEX-004"
SSH = "AAK-PQC-KEX-005"


def _scan(root: Path, files: dict[str, str]) -> list[tuple[str, str, int | None, str]]:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    findings, _ = m.scan(root)
    return [(f.rule_id, f.file_path, f.line_number, f.evidence) for f in findings]


def _lines(found: list[tuple[str, str, int | None, str]]) -> list[tuple[str, str, int | None]]:
    return [(rule, path, line) for rule, path, line, _ in found]


# ---- registry ----------------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", [TLS, SSH])
def test_the_rules_are_low_transport_findings_with_their_framework_references(rule_id: str) -> None:
    rule = RULES[rule_id]
    assert rule.severity is Severity.LOW
    assert rule.category is Category.TRANSPORT_SECURITY
    assert rule.owasp_agentic_references == ["ASI07"]
    assert rule.aicm_references == ["CEK-03"]
    assert not rule.owasp_mcp_references and not rule.cve_references
    text = " ".join((rule.title, rule.description, rule.remediation, rule.limitations)).lower()
    assert "quantum-safe" not in text and "broken" not in text


def test_the_tls_remediation_puts_the_hybrid_first_and_warns_about_old_nginx_builds() -> None:
    remediation = RULES[TLS].remediation
    assert remediation.index("X25519MLKEM768") < remediation.index("P-384")
    assert "`[emerg]`" in remediation and "OpenSSL older than 3.5" in remediation
    assert "X25519MLKEM768:P-384" in remediation


def test_the_ssh_remediation_puts_a_post_quantum_method_first() -> None:
    remediation = RULES[SSH].remediation
    assert remediation.index("mlkem768x25519-sha256") < remediation.index("curve25519-sha256")


def test_the_scanner_is_registered(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve X25519:prime256v1;\n")
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    found = {f.rule_id for f in run_scan(project_root=tmp_path, rules=[TLS, SSH]).findings}
    assert found == {TLS, SSH}


# ---- nginx -------------------------------------------------------------------------------------


@pytest.mark.parametrize("line", [
    "ssl_ecdh_curve X25519:prime256v1;",
    "ssl_ecdh_curve secp384r1;",
    'ssl_ecdh_curve "X25519:secp384r1";',
    "ssl_conf_command Groups X25519:P-256;",
    "ssl_conf_command curves P-384:P-256;",
    "ssl_conf_command MaxProtocol TLSv1.2;",
    "ssl_protocols TLSv1.2;",
    "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
])
def test_nginx_settings_that_leave_no_hybrid_fire(tmp_path: Path, line: str) -> None:
    found = _scan(tmp_path, {"nginx.conf": f"http {{\n  server {{\n    {line}\n  }}\n}}\n"})
    assert _lines(found) == [(TLS, "nginx.conf", 3)]


@pytest.mark.parametrize("line", [
    "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
    "ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;",
    "ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;",
    "ssl_ecdh_curve auto;",
    "ssl_ecdh_curve DEFAULT:-X25519MLKEM768;",
    "ssl_ecdh_curve X25519:brainpoolP256r1tls13;",
    "ssl_ecdh_curve ${NGINX_ECDH_CURVE};",
    "ssl_conf_command Groups X25519MLKEM768:X25519;",
    "ssl_conf_command MaxProtocol TLSv1.3;",
    "ssl_conf_command Options PrioritizeChaCha;",
    "ssl_protocols TLSv1.2 TLSv1.3;",
    "ssl_protocols TLSv1.3;",
    "ssl_protocols $protocols;",
    "proxy_ssl_protocols TLSv1.2;",
    "proxy_ssl_conf_command Groups X25519;",
    "# ssl_ecdh_curve X25519;",
])
def test_nginx_settings_that_keep_or_name_a_hybrid_stand_down(tmp_path: Path, line: str) -> None:
    assert _scan(tmp_path, {"nginx.conf": f"server {{\n  {line}\n}}\n"}) == []


def test_an_nginx_statement_split_across_lines_or_sharing_one_is_read(tmp_path: Path) -> None:
    text = "server {\n  ssl_protocols TLSv1.2\n                TLSv1.1;  listen 443 ssl; ssl_ecdh_curve x25519;\n}\n"
    assert _lines(_scan(tmp_path, {"site.conf": text})) == [(TLS, "site.conf", 2), (TLS, "site.conf", 3)]


@pytest.mark.parametrize("rel", [
    "nginx.conf", "deploy/nginx/default", "conf.d/mcp.conf", "sites-available/mcp", "nginx/mcp.conf.template",
    "etc/nginx.conf.j2",
])
def test_nginx_files_are_found_by_name_or_directory(tmp_path: Path, rel: str) -> None:
    assert _lines(_scan(tmp_path, {rel: "ssl_ecdh_curve X25519;\n"})) == [(TLS, rel, 1)]


def test_a_file_named_for_something_else_is_not_read_as_nginx(tmp_path: Path) -> None:
    assert _scan(tmp_path, {"notes.txt": "ssl_ecdh_curve X25519;\n", "app.py": "x = 'ssl_ecdh_curve X25519;'\n"}) == []


def test_postgres_ssl_ecdh_curve_is_not_read_as_nginx(tmp_path: Path) -> None:
    text = "ssl = on\nssl_ecdh_curve = 'prime256v1'\nssl_max_protocol_version = 'TLSv1.2'\n"
    assert _scan(tmp_path, {"postgresql.conf": text}) == []


def test_the_nginx_evidence_says_what_the_list_removes_and_names_an_unfollowed_include(tmp_path: Path) -> None:
    text = "include mime.types;\ninclude /etc/nginx/snippets/tls.conf;\nssl_ecdh_curve X25519:prime256v1;\n"
    (_, _, _, evidence), = _scan(tmp_path, {"nginx.conf": text})
    assert evidence.startswith("nginx `ssl_ecdh_curve X25519:prime256v1;` names only classical groups")
    assert "OpenSSL 3.5" in evidence and "X25519MLKEM768" in evidence
    assert evidence.endswith("(the `include` at line 2 is not followed)")


def test_nginx_stock_includes_add_no_note(tmp_path: Path) -> None:
    text = "include /etc/nginx/mime.types;\ninclude fastcgi_params;\nssl_ecdh_curve X25519;\n"
    (_, _, _, evidence), = _scan(tmp_path, {"nginx.conf": text})
    assert "include" not in evidence


# ---- OpenSSL config ----------------------------------------------------------------------------

_OPENSSL_CHAIN = (
    "openssl_conf = openssl_init\n\n[openssl_init]\nssl_conf = ssl_sect\n\n[ssl_sect]\n"
    "system_default = system_default_sect\n\n[system_default_sect]\n"
)


@pytest.mark.parametrize("body", [
    "Groups = X25519:P-256\n",
    "Curves = P-384\n",
    "groups = X25519\n",
    "RSA.Groups = X25519:P-256\n",
    "MaxProtocol = TLSv1.2\n",
    "Groups = X25519MLKEM768\nGroups = X25519\n",
])
def test_openssl_settings_in_the_ssl_conf_chain_fire(tmp_path: Path, body: str) -> None:
    found = _scan(tmp_path, {"openssl.cnf": _OPENSSL_CHAIN + body})
    assert [rule for rule, *_ in found] == [TLS]


@pytest.mark.parametrize("body", [
    "Groups = X25519MLKEM768:X25519:P-256\n",
    "Groups = DEFAULT\n",
    "Groups = $ENV::TLS_GROUPS\n",
    "Groups = X25519\nGroups = X25519MLKEM768\n",
    "MaxProtocol = TLSv1.3\n",
    "MaxProtocol = DTLSv1.2\n",
    "MinProtocol = TLSv1.2\n",
    "# Groups = X25519\n",
])
def test_openssl_settings_that_keep_a_hybrid_stand_down(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, {"openssl.cnf": _OPENSSL_CHAIN + body}) == []


def test_an_openssl_section_the_chain_does_not_name_is_not_read(tmp_path: Path) -> None:
    text = _OPENSSL_CHAIN + "MinProtocol = TLSv1.2\n\n[req_sect]\nGroups = X25519\n"
    assert _scan(tmp_path, {"openssl.cnf": text}) == []


def test_a_fragment_without_openssl_conf_is_read_in_its_system_default_section(tmp_path: Path) -> None:
    text = "[ system_default_sect ]\nGroups = X25519:secp384r1 # pinned\n\n[other]\nGroups = X25519\n"
    found = _scan(tmp_path, {"ssl/openssl-pq.cnf": text})
    assert _lines(found) == [(TLS, "ssl/openssl-pq.cnf", 2)]
    assert "in [system_default_sect]" in found[0][3]


def test_a_mysql_cnf_is_not_read_as_openssl(tmp_path: Path) -> None:
    assert _scan(tmp_path, {"my.cnf": "[mysqld]\ntls_version = TLSv1.2\nssl_cipher = x\n"}) == []


# ---- HAProxy -----------------------------------------------------------------------------------


@pytest.mark.parametrize("text,line", [
    ("global\n    ssl-default-bind-curves X25519:P-256\n", 2),
    ("global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2\n", 2),
    ("global\n    ssl-default-bind-options no-tlsv13\n", 2),
    ("frontend fe\n    bind :443 ssl crt /x.pem curves P-384:P-256\n", 2),
    ("frontend fe\n    bind :443 ssl crt /x.pem ecdhe prime256v1\n", 2),
    ("frontend fe\n    bind :443 ssl crt /x.pem force-tlsv12\n", 2),
])
def test_haproxy_settings_that_leave_no_hybrid_fire(tmp_path: Path, text: str, line: int) -> None:
    assert _lines(_scan(tmp_path, {"haproxy.cfg": text})) == [(TLS, "haproxy.cfg", line)]


@pytest.mark.parametrize("text", [
    "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n",
    "frontend fe\n    bind :443 ssl crt /x.pem curves X25519MLKEM768:X25519 ssl-max-ver TLSv1.3\n",
    "frontend fe\n    bind :443 ssl crt /x.pem force-tlsv13\n",
    "backend be\n    server s1 10.0.0.1:443 ssl curves X25519\n",
    "global\n    ssl-default-server-curves X25519\n",
    "frontend fe\n    bind :443 ssl crt /x.pem # curves X25519\n",
])
def test_haproxy_settings_that_keep_a_hybrid_or_set_upstreams_stand_down(tmp_path: Path, text: str) -> None:
    assert _scan(tmp_path, {"haproxy.cfg": text}) == []


# ---- Caddy -------------------------------------------------------------------------------------


def test_caddyfile_curves_and_protocol_cap_in_a_tls_block_fire(tmp_path: Path) -> None:
    text = ("example.com {\n\ttls {\n\t\tcurves x25519 secp256r1\n\t\tprotocols tls1.2 tls1.2\n\t}\n"
            "\treverse_proxy localhost:8080\n}\n")
    assert _lines(_scan(tmp_path, {"Caddyfile": text})) == [(TLS, "Caddyfile", 3), (TLS, "Caddyfile", 4)]


@pytest.mark.parametrize("text", [
    "example.com {\n\ttls {\n\t\tcurves x25519mlkem768 x25519\n\t\tprotocols tls1.2\n\t}\n}\n",
    "example.com {\n\ttls {\n\t\tcurves {$CADDY_CURVES}\n\t}\n}\n",
    "example.com {\n\treverse_proxy localhost:8080 {\n\t\ttransport http {\n\t\t\ttls_curves x25519\n\t\t}\n\t}\n}\n",
    "example.com {\n\tcurves x25519\n}\n",
    "example.com {\n\ttls {\n\t\t# curves x25519\n\t}\n}\n",
])
def test_caddyfile_settings_that_keep_a_hybrid_or_are_outside_tls_stand_down(tmp_path: Path, text: str) -> None:
    assert _scan(tmp_path, {"Caddyfile": text}) == []


def test_caddy_json_reads_curves_and_protocol_max_in_connection_policies(tmp_path: Path) -> None:
    text = ('{"apps": {"http": {"servers": {"s": {"tls_connection_policies": [\n'
            '  {"curves": ["x25519", "secp384r1"],\n   "protocol_max": "tls1.2"}]}}}}}\n')
    assert _lines(_scan(tmp_path, {"caddy.json": text})) == [(TLS, "caddy.json", 2), (TLS, "caddy.json", 3)]


def test_a_json_curves_key_outside_caddy_is_not_read(tmp_path: Path) -> None:
    assert _scan(tmp_path, {"jwks.json": '{"curves": ["P-256"], "protocol_max": "tls1.2"}'}) == []


# ---- Envoy -------------------------------------------------------------------------------------

_ENVOY = """static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          common_tls_context:
            tls_params:
{params}
"""


@pytest.mark.parametrize("params", [
    "              ecdh_curves:\n              - X25519\n              # fallback\n              - P-256",
    "              ecdh_curves: [X25519, P-256]",
    "              ecdh_curves: [\"P-384\"]",
    "              tls_maximum_protocol_version: TLSv1_2",
])
def test_envoy_tls_params_that_leave_no_hybrid_fire(tmp_path: Path, params: str) -> None:
    found = _scan(tmp_path, {"envoy.yaml": _ENVOY.format(params=params)})
    assert _lines(found) == [(TLS, "envoy.yaml", 8)]


@pytest.mark.parametrize("params", [
    "              ecdh_curves:\n              - X25519MLKEM768\n              - X25519",
    "              ecdh_curves: [X25519MLKEM768, P-256]",
    "              ecdh_curves: []",
    "              ecdh_curves: *curves",
    "              tls_maximum_protocol_version: TLSv1_3",
    "              tls_maximum_protocol_version: TLS_AUTO",
])
def test_envoy_tls_params_that_keep_a_hybrid_stand_down(tmp_path: Path, params: str) -> None:
    assert _scan(tmp_path, {"envoy.yaml": _ENVOY.format(params=params)}) == []


def test_envoy_runtime_flag_off_fires_and_on_does_not(tmp_path: Path) -> None:
    off = ("layered_runtime:\n  layers:\n  - name: static\n    static_layer:\n"
           "      envoy.reloadable_features.pqc_default_ecdh_curves: false\n")
    assert _lines(_scan(tmp_path / "a", {"envoy.yaml": off})) == [(TLS, "envoy.yaml", 5)]
    assert _scan(tmp_path / "b", {"envoy.yaml": off.replace("false", "true")}) == []


def test_istio_and_envoy_gateway_ecdh_curves_are_read_as_envoy(tmp_path: Path) -> None:
    files = {
        "istio.yaml": "meshConfig:\n  tlsDefaults:\n    ecdhCurves:\n      - P-256\n",
        "ctp.json": '{"spec": {"tls": {"ecdhCurves": ["X25519", "P-256"], "maxVersion": "1.2"}}}',
    }
    assert _lines(_scan(tmp_path, files)) == [(TLS, "ctp.json", 1), (TLS, "istio.yaml", 3)]


# ---- Traefik -----------------------------------------------------------------------------------


def test_traefik_toml_with_a_multi_line_list_and_a_cap_fires(tmp_path: Path) -> None:
    text = ('[tls.options]\n  [tls.options.default]\n    curvePreferences = [\n      "CurveP521",  # strongest\n'
            '      "CurveP384",\n    ]\n    maxVersion = "VersionTLS12"\n')
    assert _lines(_scan(tmp_path, {"dynamic.toml": text})) == [(TLS, "dynamic.toml", 3), (TLS, "dynamic.toml", 7)]


@pytest.mark.parametrize("text", [
    "tls:\n  options:\n    default:\n      curvePreferences:\n        - X25519MLKEM768\n        - CurveP256\n",
    "spec:\n  curvePreferences: [SecP256r1MLKEM768, CurveP256]\n  maxVersion: VersionTLS13\n",
    "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n",
])
def test_traefik_settings_that_keep_a_hybrid_stand_down(tmp_path: Path, text: str) -> None:
    assert _scan(tmp_path, {"tlsoption.yaml": text}) == []


def test_traefik_yaml_block_list_of_classical_curves_fires(tmp_path: Path) -> None:
    text = "tls:\n  options:\n    default:\n      curvePreferences:\n        - CurveP521\n        - CurveP384\n"
    (_, _, line, evidence), = _scan(tmp_path, {"dynamic.yaml": text})
    assert line == 4 and "Go 1.24" in evidence and "[CurveP521, CurveP384]" in evidence


# ---- OpenSSH -----------------------------------------------------------------------------------


@pytest.mark.parametrize("value", [
    "curve25519-sha256,ecdh-sha2-nistp256",
    "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,ext-info-s",
    "-mlkem*,sntrup*",
    "-*",
    "-mlkem768x25519-sha256,sntrup761x25519-sha512*",
    "-?lkem*,s?trup*",
])
def test_sshd_kex_lists_that_leave_no_post_quantum_method_fire(tmp_path: Path, value: str) -> None:
    found = _scan(tmp_path, {"sshd_config": f"Port 22\nKexAlgorithms {value}\n"})
    assert _lines(found) == [(SSH, "sshd_config", 2)]


@pytest.mark.parametrize("value", [
    "mlkem768x25519-sha256,curve25519-sha256",
    "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
    "mlkem1024nistp384-sha384",
    "+diffie-hellman-group14-sha1",
    "^curve25519-sha256",
    "-mlkem768x25519-sha256",
    "-diffie-hellman*,ecdh-sha2-nistp521",
    "curve25519-sha256,made-up-kex@example.com",
    "Curve25519-SHA256",
    "{{ ssh_kex_algorithms | join(',') }}",
])
def test_sshd_kex_values_that_keep_a_post_quantum_method_stand_down(tmp_path: Path, value: str) -> None:
    assert _scan(tmp_path, {"sshd_config": f"KexAlgorithms {value}\n"}) == []


@pytest.mark.parametrize("line", [
    "KexAlgorithms=curve25519-sha256",
    "kexalgorithms = curve25519-sha256",
    'KexAlgorithms "curve25519-sha256"',
    "KexAlgorithms curve25519-sha256 # pinned",
])
def test_openssh_line_syntax_is_read(tmp_path: Path, line: str) -> None:
    assert _lines(_scan(tmp_path, {"sshd_config": line + "\n"})) == [(SSH, "sshd_config", 1)]


def test_only_the_first_sshd_value_counts_and_match_blocks_are_skipped(tmp_path: Path) -> None:
    text = ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nKexAlgorithms curve25519-sha256\n"
            "Match User git\n    KexAlgorithms curve25519-sha256\n")
    assert _scan(tmp_path, {"sshd_config": text}) == []
    later = "Port 22\nKexAlgorithms curve25519-sha256\nKexAlgorithms mlkem768x25519-sha256\n"
    assert _lines(_scan(tmp_path / "b", {"sshd_config": later})) == [(SSH, "sshd_config", 2)]


def test_ssh_client_scopes_follow_first_obtained_value(tmp_path: Path) -> None:
    text = ("Host legacy\n    KexAlgorithms curve25519-sha256\n"
            "Host *\n    KexAlgorithms ecdh-sha2-nistp256\n"
            "Host later\n    KexAlgorithms curve25519-sha256\n")
    found = _scan(tmp_path, {".ssh/config": text})
    assert _lines(found) == [(SSH, ".ssh/config", 2), (SSH, ".ssh/config", 4)]
    assert "under `Host legacy`" in found[0][3] and "under `Host *`" in found[1][3]
    global_first = "KexAlgorithms mlkem768x25519-sha256\nHost old\n    KexAlgorithms curve25519-sha256\n"
    assert _scan(tmp_path / "b", {"ssh_config": global_first}) == []


@pytest.mark.parametrize("rel", [
    "sshd_config", "etc/ssh/sshd_config.d/10-kex.conf", "ssh_config", "etc/ssh/ssh_config.d/x.conf", ".ssh/config",
    "templates/sshd_config.j2",
])
def test_ssh_files_are_found_by_name_or_directory(tmp_path: Path, rel: str) -> None:
    assert _lines(_scan(tmp_path, {rel: "KexAlgorithms curve25519-sha256\n"})) == [(SSH, rel, 1)]


def test_a_file_named_config_outside_dot_ssh_is_not_read(tmp_path: Path) -> None:
    assert _scan(tmp_path, {"config": "KexAlgorithms curve25519-sha256\n"}) == []


def test_the_ssh_evidence_names_an_include_read_first(tmp_path: Path) -> None:
    text = "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n"
    (_, _, _, evidence), = _scan(tmp_path, {"sshd_config": text})
    assert evidence.startswith("sshd `KexAlgorithms curve25519-sha256` names only classical methods")
    assert evidence.endswith("(the Include at line 1, read first, is not followed)")


def test_warn_weak_crypto_is_inventory_not_a_finding(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text("WarnWeakCrypto no\n")
    findings, files = m.scan(tmp_path)
    assert findings == [] and files == {"sshd_config"}
    (asset,) = m.crypto_assets(tmp_path)
    assert asset.asset_type == "protocol" and asset.name == "SSH"
    assert ("symbol", "WarnWeakCrypto") in asset.properties and ("settingValue", "no") in asset.properties


def test_the_glob_agrees_with_fnmatch_on_openssh_wildcards() -> None:
    names = list(m._PQ_DEFAULTS) + ["", "a", "aa"]
    rng = random.Random(20261205)
    for _ in range(20_000):
        raw = "".join(rng.choice("mlks*?e-2a@") for _ in range(rng.randint(0, 10)))
        pattern = m._STARS_RE.sub("*", raw)
        runs = m._LITERAL_RUN_RE.findall(pattern)
        for name in names:
            assert m._glob(name, pattern, runs) == fnmatch.fnmatchcase(name, raw), (name, raw)


# ---- shared behaviour --------------------------------------------------------------------------


def test_a_long_value_is_shortened_in_evidence(tmp_path: Path) -> None:
    value = ":".join(["X25519"] * 400)
    (_, _, _, evidence), = _scan(tmp_path, {"nginx.conf": f"ssl_ecdh_curve {value};\n"})
    assert len(evidence) < 1_000 and "..." in evidence


def test_vendored_and_worktree_copies_are_not_read(tmp_path: Path) -> None:
    files = {"node_modules/x/nginx.conf": "ssl_ecdh_curve X25519;\n",
             ".claude/worktrees/w/nginx.conf": "ssl_ecdh_curve X25519;\n"}
    assert _scan(tmp_path, files) == []


def test_crypto_assets_inventory_every_setting_from_the_same_parse(tmp_path: Path) -> None:
    files = {
        "nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_protocols TLSv1.2;\n",
        "sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
    }
    found = _scan(tmp_path, files)
    assets = m.crypto_assets(tmp_path)
    assert assets == sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.asset_type, a.properties))
    assert {(a.path, a.line) for a in assets} >= {(path, line) for _, path, line, _ in found}
    by_name = {a.name: a for a in assets if a.asset_type == "algorithm"}
    assert by_name["X25519MLKEM768"].algorithm is None and by_name["x25519"].algorithm is None
    assert by_name["X25519MLKEM768"].properties == (("symbol", "ssl_ecdh_curve"),)
    assert ("symbol", "KexAlgorithms") in by_name["mlkem768x25519-sha256"].properties
    assert ("postQuantum", "true") in by_name["mlkem768x25519-sha256"].properties
    assert ("postQuantum", "false") in by_name["curve25519-sha256"].properties
    protocols = [a for a in assets if a.asset_type == "protocol"]
    assert [(a.name, a.line) for a in protocols] == [("TLS", 1), ("TLS", 2), ("SSH", 1)]
    assert all(a.source == "pq_server_config" for a in assets)


def test_crypto_assets_name_no_unknown_ssh_method(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text("KexAlgorithms " + ",".join(f"x{i}" for i in range(500)) + "\n")
    assert [a.asset_type for a in m.crypto_assets(tmp_path)] == ["protocol"]


def test_protocol_assets_follow_the_cbom_conventions(tmp_path: Path) -> None:
    files = {
        "nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\nssl_protocols TLSv1.1 TLSv1.2;\n",
        "envoy.yaml": "tls_params:\n  tls_maximum_protocol_version: TLSv1_2\n",
        "dynamic.toml": 'maxVersion = "VersionTLS12"\n',
        "haproxy.cfg": "bind :443 ssl crt /x.pem no-tlsv13\n",
    }
    _scan(tmp_path, files)
    protocols = {(a.path, a.line): a.properties for a in m.crypto_assets(tmp_path) if a.asset_type == "protocol"}
    groups = [v for k, v in protocols[("nginx.conf", 1)] if k == "tlsGroup"]
    assert groups == ["X25519MLKEM768", "x25519", "secp384r1"]
    assert ("symbol", "ssl_ecdh_curve") in protocols[("nginx.conf", 1)]
    for where in (("nginx.conf", 2), ("envoy.yaml", 2), ("dynamic.toml", 1), ("haproxy.cfg", 1)):
        assert ("protocolVersion", "1.2") in protocols[where], where
    assert all(key != "value" for props in protocols.values() for key, _ in props)
