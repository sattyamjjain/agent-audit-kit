"""`aak sbom --format cbom`: a CycloneDX 1.7 cryptographic bill of materials.

The CBOM lists what AAK's static readers saw and judges nothing. These tests
hold it to the CycloneDX 1.7 schema (vendored under tests/fixtures/cyclonedx/,
whose README names the tag and commit of each file), to one set of bytes for one tree under
every hash seed, to the CryptoAsset contract the scanners feed it through, and
to never carrying key material, which they generate at test time: no private
key is committed.

The golden file is the inventory's reading of tests/fixtures/cbom/project with
two PEM files written at test time (`_project`). Rewrite it, after reading the
diff, with:

    AAK_WRITE_CBOM_GOLDEN=1 PYTHONPATH=. python3 -m pytest -q tests/test_cbom.py -k golden
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import __version__
from agent_audit_kit.cli import cli
from agent_audit_kit.output import cbom
from agent_audit_kit.output.sbom import emit_cyclonedx
from agent_audit_kit.scanners import _crypto_inventory
from agent_audit_kit.scanners._crypto_assets import JOSE_ALGS, Algorithm, CryptoAsset

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "cbom"
SCHEMAS = REPO / "tests" / "fixtures" / "cyclonedx"
GOLDEN = FIXTURES / "golden.cbom.json"
CYCLONEDX_15_GOLDEN = FIXTURES / "cyclonedx-1.5.golden.json"
INVENTORY_ONLY = ("agent_audit_kit.scanners._crypto_inventory",)
FAKE = "agent_audit_kit.scanners.pq_kex"


def _project(tmp_path: Path) -> Path:
    """The fixture project, plus two PEM files written here (labels only matter to the reader)."""
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "project", root)
    (root / "config" / "server.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", encoding="utf-8")
    # The private-key armor is joined here, so no key-shaped block sits in this file.
    label = "EC " + "PRIVATE KEY"
    (root / "config" / "tls.pem").write_text(
        f"# placeholder bodies\n-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n"
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", encoding="utf-8")
    return root


def _versionless(text: str) -> dict[str, Any]:
    """The document with the tool's version masked, so a release bump moves no golden file."""
    doc = json.loads(text)
    for tool in doc["metadata"]["tools"]["components"]:
        assert tool["version"] == __version__
        tool["version"] = "<version>"
    return doc


def _validator() -> Any:
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schemas = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.glob("*.schema.json"))]
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.Resource.from_contents(s)) for s in schemas)
    bom = next(s for s in schemas if s["$id"].endswith("/bom-1.7.schema.json"))
    validator_cls = jsonschema.Draft7Validator
    return validator_cls(bom, registry=registry, format_checker=validator_cls.FORMAT_CHECKER)


def _assert_valid(doc: dict[str, Any]) -> None:
    errors = sorted(_validator().iter_errors(doc), key=lambda e: list(e.absolute_path))
    assert not errors, [(list(e.absolute_path), e.message[:200]) for e in errors[:5]]


def _by_name(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in doc["components"]}


def _fake_source(monkeypatch: pytest.MonkeyPatch, name: str, assets: list[CryptoAsset] | Exception) -> None:
    module = types.ModuleType(name)

    def crypto_assets(project_root: Path) -> list[CryptoAsset]:
        if isinstance(assets, Exception):
            raise assets
        return list(assets)

    module.crypto_assets = crypto_assets  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, name, module)


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------


def test_the_fixture_cbom_matches_its_golden_file(tmp_path: Path) -> None:
    out = cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY)
    assert not out.incomplete
    got = json.dumps(_versionless(out.text), indent=2) + "\n"
    if os.environ.get("AAK_WRITE_CBOM_GOLDEN"):
        GOLDEN.write_text(got, encoding="utf-8")
    assert got == GOLDEN.read_text(encoding="utf-8")


# Families the vendored `master` cryptography-defs adds to tag 1.7.2's: a CBOM
# naming one would fail a validator holding the 1.7.2 copy.
_NOT_IN_1_7_2 = frozenset({"BIKE", "Classic-McEliece", "Composite-ML-DSA", "Falcon", "FrodoKEM", "HQC"})


def test_the_fixture_cbom_is_valid_cyclonedx_1_7(tmp_path: Path) -> None:
    doc = json.loads(cbom.emit_cbom(_project(tmp_path)).text)
    assert doc["specVersion"] == "1.7" and doc["$schema"].endswith("bom-1.7.schema.json")
    assert doc["serialNumber"].startswith("urn:uuid:")
    _assert_valid(doc)
    families = {c["cryptoProperties"].get("algorithmProperties", {}).get("algorithmFamily") for c in doc["components"]}
    assert not families & _NOT_IN_1_7_2


def test_the_validator_rejects_a_family_outside_the_registry(tmp_path: Path) -> None:
    """The vendored schemas are wired up: a family the 1.7 registry lacks fails."""
    doc = json.loads(cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY).text)
    doc["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "RSA"
    assert list(_validator().iter_errors(doc))


def test_every_collector_is_in_the_fixture_cbom(tmp_path: Path) -> None:
    doc = json.loads(cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY).text)
    seen = {(o["location"], o.get("symbol")) for c in doc["components"] for o in c["evidence"]["occurrences"]}
    for location, symbol in [
        ("auth/tokens.py", "jwt.encode(algorithm=)"),               # PyJWT
        ("auth/tokens.py", "jose_jwt.decode(algorithms=)"),         # python-jose
        ("auth/tokens.py", "JsonWebToken"),                         # Authlib
        ("auth/tokens.py", "signer.add_signature; signer.add_signature(alg=)"),  # jwcrypto
        ("crypto/keys.py", "rsa.generate_private_key"),             # pyca keygen
        ("crypto/keys.py", "mlkem.MLKEM768PrivateKey.generate"),
        ("crypto/keys.py", "sign(PSS)"),                            # pyca use
        ("web/token.ts", "algorithm:"),                             # jsonwebtoken
        ("web/token.ts", "alg:"),                                   # jose
        ("web/token.ts", "importSPKI"),
        ("web/token.ts", "generateKeyPairSync"),                    # Node crypto
        ("svc/keys.go", "mlkem.GenerateKey768"),                    # Go
        (".well-known/jwks.json", "keys[5]"),                       # JWKS, RFC 9964 AKP
        (".well-known/openid-configuration", "id_token_signing_alg_values_supported"),
        ("config/server.crt", "CERTIFICATE"),                       # PEM labels
        ("config/tls.pem", "EC PRIVATE KEY"),
    ]:
        assert (location, symbol) in seen, (location, symbol)
    names = _by_name(doc)
    assert names["ML-DSA-65"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert names["EC PRIVATE KEY"]["cryptoProperties"]["relatedCryptoMaterialProperties"] == {
        "type": "private-key", "format": "PEM"}


def test_what_the_inventory_does_not_read_stays_out(tmp_path: Path) -> None:
    """Commented-out calls, a JOSE-shaped literal in a file importing no JOSE
    library, `alg: none` and a symmetric JWK without an `alg` name nothing."""
    text = cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY).text
    doc = json.loads(text)
    names = set(_by_name(doc))
    assert "HS512" not in names and "RS512" not in names and "RSA-1024 key" not in names
    assert "auth/no_jwt_import.py" not in text and "config/settings.json" not in text
    assert "keys[7]" not in text
    occurrences = [o for c in doc["components"] for o in c["evidence"]["occurrences"]]
    assert not [o for o in occurrences if o["location"] == "auth/tokens.py" and o.get("line") == 33]


def test_symmetric_algorithms_carry_no_quantum_level(tmp_path: Path) -> None:
    doc = json.loads(cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY).text)
    hs256 = _by_name(doc)["HS256"]["cryptoProperties"]["algorithmProperties"]
    assert hs256["primitive"] == "mac" and "nistQuantumSecurityLevel" not in hs256


def test_metadata_names_the_tool_and_project_and_claims_no_completeness(tmp_path: Path) -> None:
    doc = json.loads(cbom.emit_cbom(_project(tmp_path)).text)
    meta = doc["metadata"]
    assert meta["tools"]["components"] == [{"type": "application", "name": "agent-audit-kit", "version": __version__}]
    assert meta["component"]["name"] == "project"
    assert meta["lifecycles"] == [{"phase": "pre-build"}]
    props = {(p["name"], p["value"]) for p in meta["properties"]}
    assert ("aak:cbom:scope", cbom.SCOPE_NOTE) in props
    assert ("aak:cbom:reader", "_crypto_inventory") in props
    assert doc["compositions"] == [{"aggregate": "unknown", "assemblies": ["project"]}]
    note = cbom.SCOPE_NOTE.lower()
    assert "not a complete inventory" in note and "no judgment" in note
    for claim in ("quantum-safe", "quantum safe", "readiness score", "compliant", "is secure"):
        assert claim not in json.dumps(doc).lower(), claim


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_two_runs_give_the_same_bytes_and_no_wall_clock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    root = _project(tmp_path)
    first, second = cbom.emit_cbom(root).text, cbom.emit_cbom(root).text
    assert first == second
    assert "timestamp" not in json.loads(first)["metadata"]


_SEED_PROBE = """
import sys
from pathlib import Path
from agent_audit_kit.output.cbom import emit_cbom
sys.stdout.write(emit_cbom(Path(sys.argv[1])).text)
"""


def test_the_cbom_is_byte_identical_under_six_hash_seeds(tmp_path: Path) -> None:
    root = _project(tmp_path)
    outputs = set()
    for seed in range(6):
        env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
        env.update(PYTHONHASHSEED=str(seed), PYTHONPATH=str(REPO))
        run = subprocess.run([sys.executable, "-c", _SEED_PROBE, str(root)], capture_output=True, text=True,
                             env=env, timeout=120, check=True)
        outputs.add(run.stdout)
    assert len(outputs) == 1


def test_source_date_epoch_sets_the_timestamp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796428800")
    doc = json.loads(cbom.emit_cbom(_project(tmp_path), INVENTORY_ONLY).text)
    assert doc["metadata"]["timestamp"] == "2026-12-05T00:00:00Z"
    _assert_valid(doc)


def test_a_malformed_source_date_epoch_stops_the_cli(tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["sbom", str(_project(tmp_path)), "--format", "cbom"],
                             env={"SOURCE_DATE_EPOCH": "yesterday"})
    assert res.exit_code == 2
    assert "SOURCE_DATE_EPOCH" in res.output


def test_the_serial_number_follows_the_content(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = json.loads(cbom.emit_cbom(root, INVENTORY_ONLY).text)["serialNumber"]
    tokens = root / "auth" / "tokens.py"
    tokens.write_text("\n" + tokens.read_text(encoding="utf-8"), encoding="utf-8")
    after = json.loads(cbom.emit_cbom(root, INVENTORY_ONLY).text)["serialNumber"]
    assert before != after


# ---------------------------------------------------------------------------
# The CryptoAsset contract
# ---------------------------------------------------------------------------


def _contract_assets() -> list[CryptoAsset]:
    return [
        CryptoAsset("algorithm", "X25519MLKEM768", "server.js", 9, "pq_kex", None, (("symbol", "ecdhCurve"),)),
        CryptoAsset("algorithm", "X25519MLKEM768", "server.js", 3, "pq_kex", None, (("symbol", "ecdhCurve"),)),
        CryptoAsset("algorithm", "x25519", "app.py", 4, "pq_kex", None, (("symbol", "set_ecdh_curve"),)),
        CryptoAsset("protocol", "TLS", "nginx.conf", 12, "pq_server_config", None, (
            ("protocolVersion", "1.3"), ("tlsGroup", "X25519MLKEM768"), ("tlsGroup", "x25519"),
            ("symbol", "ssl_ecdh_curve"))),
        CryptoAsset("certificate", "CN=ca.example.test", "certs/ca.pem", 1, "pq_certs", JOSE_ALGS["ES256"], (
            ("subjectName", "CN=ca.example.test"), ("issuerName", "CN=ca.example.test"),
            ("notValidAfter", "2027-03-15T00:00:00Z"), ("notValidBefore", "last spring"))),
        CryptoAsset("related-crypto-material", "id_ed25519", "deploy/id_ed25519", 1, "pq_certs", None, (
            ("materialType", "private-key"), ("size", "256"), ("value", "the-key-bytes"),
            ("note", "-----BEGIN OPENSSH PRIVATE KEY-----"), ("blob", "Zm9v" * 20))),
    ]


def test_assets_from_a_scanner_appear_with_their_occurrences(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_source(monkeypatch, FAKE, _contract_assets())
    out = cbom.emit_cbom(tmp_path, (FAKE, *INVENTORY_ONLY))
    doc = json.loads(out.text)
    _assert_valid(doc)
    names = _by_name(doc)

    hybrid = names["X25519MLKEM768"]
    assert hybrid["cryptoProperties"]["algorithmProperties"] == {"primitive": "combiner", "nistQuantumSecurityLevel": 3}
    assert [(o["location"], o["line"]) for o in hybrid["evidence"]["occurrences"]] == [("server.js", 3), ("server.js", 9)]
    assert hybrid["evidence"]["occurrences"][0]["additionalContext"] == "read by pq_kex"

    x25519 = names["X25519"]["cryptoProperties"]["algorithmProperties"]
    assert x25519["algorithmFamily"] == "ECDH" and x25519["ellipticCurve"] == "other/Curve25519"

    tls = names["TLS"]["cryptoProperties"]["protocolProperties"]
    assert tls == {"type": "tls", "version": "1.3", "cipherSuites": [{"tlsGroups": ["X25519MLKEM768", "x25519"]}]}

    cert = names["CN=ca.example.test"]
    props = cert["cryptoProperties"]["certificateProperties"]
    assert props["subjectName"] == "CN=ca.example.test" and props["notValidAfter"] == "2027-03-15T00:00:00Z"
    assert "notValidBefore" not in props
    assert {"name": "aak:notValidBefore", "value": "last spring"} in cert["properties"]
    assert props["relatedCryptographicAssets"] == [{"type": "algorithm", "ref": names["ES256"]["bom-ref"]}]
    assert names["ES256"]["evidence"]["occurrences"] == [
        {"location": "certs/ca.pem", "line": 1, "additionalContext": "read by pq_certs"}]

    key = names["id_ed25519"]
    assert key["cryptoProperties"]["relatedCryptoMaterialProperties"] == {"type": "private-key", "size": 256}
    assert "properties" not in key
    for leaked in ("the-key-bytes", "BEGIN OPENSSH", "Zm9vZm9v"):
        assert leaked not in out.text


def test_a_hybrid_group_is_never_split_into_its_halves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_source(monkeypatch, FAKE, _contract_assets()[:2])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE,)).text)
    assert [c["name"] for c in doc["components"]] == ["X25519MLKEM768"]


def test_a_pem_label_certificate_gives_way_to_a_parsed_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                                               encoding="utf-8")
    (tmp_path / "certs" / "other.crt").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                                                  encoding="utf-8")
    _fake_source(monkeypatch, FAKE, [_contract_assets()[4]])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE, *INVENTORY_ONLY)).text)
    certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert sorted((c["name"], c["evidence"]["occurrences"][0]["location"]) for c in certs) == [
        ("CERTIFICATE", "certs/other.crt"), ("CN=ca.example.test", "certs/ca.pem")]


def test_two_certificates_a_reader_cannot_tell_apart_stay_two(tmp_path: Path) -> None:
    for name in ("a.crt", "b.crt"):
        (tmp_path / name).write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                                     encoding="utf-8")
    doc = json.loads(cbom.emit_cbom(tmp_path, INVENTORY_ONLY).text)
    assert len([c for c in doc["components"] if c["name"] == "CERTIFICATE"]) == 2


def test_a_missing_source_or_one_without_crypto_assets_is_skipped(tmp_path: Path) -> None:
    out = cbom.emit_cbom(tmp_path, ("agent_audit_kit.scanners.no_such_module", "agent_audit_kit.scanners.mcp_config"))
    assert not out.incomplete
    props = json.loads(out.text)["metadata"]["properties"]
    assert not [p for p in props if p["name"] == "aak:cbom:reader"]


def test_a_source_that_raises_is_named_and_the_cli_exits_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_source(monkeypatch, FAKE, RuntimeError("quoting /etc/shadow here"))
    out = cbom.emit_cbom(tmp_path, (FAKE, *INVENTORY_ONLY))
    assert out.failed == (("pq_kex", "RuntimeError"),)
    assert "/etc/shadow" not in out.text
    props = {(p["name"], p["value"]) for p in json.loads(out.text)["metadata"]["properties"]}
    assert ("aak:cbom:reader-failed", "pq_kex: RuntimeError") in props
    res = CliRunner().invoke(cli, ["sbom", str(tmp_path), "--format", "cbom"])
    assert res.exit_code == 1
    assert "INCOMPLETE CBOM: reader pq_kex failed (RuntimeError)" in res.output


def test_a_refused_file_is_named_as_not_read(tmp_path: Path) -> None:
    (tmp_path / "jwks.json").write_text('{"kty": "EC", "x": ' + "[" * 600 + "]" * 600 + "}", encoding="utf-8")
    out = cbom.emit_cbom(tmp_path, INVENTORY_ONLY)
    assert [path for path, _ in out.not_read] == ["jwks.json"]
    props = [p for p in json.loads(out.text)["metadata"]["properties"] if p["name"] == "aak:cbom:not-read"]
    assert len(props) == 1 and props[0]["value"].startswith("jwks.json: ")


def test_a_namespaced_property_name_is_kept_as_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pq_certs and a2a_protocol name their own properties `aak:ca`, `aak:note`:
    they come out as written, never `aak:aak:ca`, and a bare name gains `aak:`."""
    _fake_source(monkeypatch, FAKE, [CryptoAsset("certificate", "CN=x", "x.crt", 1, "pq_certs", None, (
        ("aak:ca", "true"), ("aak:selfIssued", "false"), ("cdx:other", "kept"), ("plain", "y")))])
    out = cbom.emit_cbom(tmp_path, (FAKE,))
    assert "aak:aak:" not in out.text
    (cert,) = json.loads(out.text)["components"]
    assert [p["name"] for p in cert["properties"]] == ["aak:ca", "aak:plain", "aak:selfIssued", "cdx:other"]


def test_a_setting_value_is_kept_and_keeps_settings_apart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pq_server_config passes each setting's `value`. Only key material's
    `value` is dropped: dropping a TLS setting's merged two nginx settings that
    differ only in their curves into one component."""
    _fake_source(monkeypatch, FAKE, [
        CryptoAsset("protocol", "TLS", "a/nginx.conf", 8, "pq_server_config", None, (
            ("product", "nginx"), ("setting", "ssl_ecdh_curve"), ("value", "X25519:prime256v1"))),
        CryptoAsset("protocol", "TLS", "b/nginx.conf", 8, "pq_server_config", None, (
            ("product", "nginx"), ("setting", "ssl_ecdh_curve"), ("value", "X25519MLKEM768:X25519"))),
    ])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE,)).text)
    _assert_valid(doc)
    values = sorted(p["value"] for c in doc["components"] for p in c["properties"] if p["name"] == "aak:value")
    assert values == ["X25519:prime256v1", "X25519MLKEM768:X25519"]


def test_a_hex_serial_is_kept_and_a_base64_run_is_not(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 32-octet serial as `openssl x509 -serial` prints it, negative too, is
    64 hex digits: kept. A base64 run of the same length mixes cases: dropped."""
    serial = "-" + "7F" * 32
    blob = base64.b64encode(bytes(range(48))).decode()
    _fake_source(monkeypatch, FAKE, [CryptoAsset("certificate", "CN=x", "x.crt", 1, "pq_certs", None, (
        ("serialNumber", serial), ("aak:fingerprint", "ab" * 32), ("aak:blob", blob)))])
    out = cbom.emit_cbom(tmp_path, (FAKE,))
    (cert,) = json.loads(out.text)["components"]
    assert cert["cryptoProperties"]["certificateProperties"]["serialNumber"] == serial
    assert cert["properties"] == [{"name": "aak:fingerprint", "value": "ab" * 32}]
    assert blob not in out.text



def _cert(path: str, line: int | None, serial: str | None, ext: str, encoding: str,
          issuer: str = "CN=Example Root", subject: str = "CN=svc") -> CryptoAsset:
    props = [("subjectName", subject), ("issuerName", issuer), ("certificateFormat", "X.509"),
             ("certificateFileExtension", ext), ("aak:encoding", encoding), ("aak:ca", "false")]
    if serial:
        props.append(("serialNumber", serial))
    return CryptoAsset("certificate", "svc", path, line, "pq_certs", JOSE_ALGS["ES256"], tuple(sorted(props)))


def test_one_certificate_in_two_files_is_one_component(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Issuer and serial number name a certificate. What its copies share stays
    on the component; what differs (the file extension, the encoding) moves to
    each occurrence. Without a serial, each place stays its own component, and
    so does a certificate that reuses another's issuer and serial under another
    subject, as test CAs do."""
    _fake_source(monkeypatch, FAKE, [
        _cert("certs/svc.pem", 1, "5E39FB30", "pem", "PEM"),
        _cert("certs/svc.der", None, "5E39FB30", "der", "DER"),
        _cert("other/svc.pem", 1, "5E39FB30", "pem", "PEM", issuer="CN=Other Root"),
        _cert("legacy/a.pem", 1, None, "pem", "PEM"),
        _cert("legacy/b.pem", 1, None, "pem", "PEM"),
        _cert("reused/serial.pem", 1, "5E39FB30", "pem", "PEM", subject="CN=another"),
    ])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE,)).text)
    _assert_valid(doc)
    certs = {tuple(o["location"] for o in c["evidence"]["occurrences"]): c
             for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"}
    assert sorted(certs) == [("certs/svc.der", "certs/svc.pem"), ("legacy/a.pem",), ("legacy/b.pem",),
                             ("other/svc.pem",), ("reused/serial.pem",)]
    merged = certs[("certs/svc.der", "certs/svc.pem")]
    props = merged["cryptoProperties"]["certificateProperties"]
    assert props["serialNumber"] == "5E39FB30" and "certificateFileExtension" not in props
    assert merged["properties"] == [{"name": "aak:ca", "value": "false"}]
    assert [o["additionalContext"] for o in merged["evidence"]["occurrences"]] == [
        "read by pq_certs; aak:encoding: DER; certificateFileExtension: der",
        "read by pq_certs; aak:encoding: PEM; certificateFileExtension: pem",
    ]
    single = certs[("legacy/a.pem",)]["cryptoProperties"]["certificateProperties"]
    assert single["certificateFileExtension"] == "pem"


def test_an_algorithm_keeps_what_one_place_says_on_that_occurrence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a2a_protocol's dual-signature note is about one Agent Card: it rides on
    that card's occurrence, not on ML-DSA-65's component, which also lists a
    JWK Set and a key generation the note says nothing of."""
    note = "a client that accepts any one signature still accepts this card without its ML-DSA one"
    _fake_source(monkeypatch, FAKE, [
        CryptoAsset("algorithm", "ML-DSA-65", "agent-card.json", 7, "a2a_protocol", JOSE_ALGS["ML-DSA-65"], (
            ("aak:note", note), ("cryptoFunction", "sign"), ("symbol", "signatures[1]"))),
        CryptoAsset("algorithm", "ML-DSA-65", "jwks.json", 3, "_crypto_inventory", JOSE_ALGS["ML-DSA-65"], (
            ("symbol", "keys[0]"),)),
    ])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE,)).text)
    (alg,) = doc["components"]
    assert "properties" not in alg
    assert alg["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["sign"]
    assert [o["additionalContext"] for o in alg["evidence"]["occurrences"]] == [
        f"read by a2a_protocol; aak:note: {note}", "read by _crypto_inventory"]


def test_pq_server_config_settings_map_to_protocol_properties(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Lane B's conventions: `symbol` is the directive, `protocolVersion` the
    highest version allowed, `tlsGroup` in preference order, `settingValue` as
    written; each group is an algorithm asset resolved by name."""
    _fake_source(monkeypatch, FAKE, [
        CryptoAsset("protocol", "TLS", "nginx.conf", 8, "pq_server_config", None, (
            ("symbol", "ssl_ecdh_curve"), ("product", "nginx"), ("settingValue", "X25519:secp256r1:X25519MLKEM768"),
            ("protocolVersion", "1.2"), ("tlsGroup", "x25519"), ("tlsGroup", "secp256r1"),
            ("tlsGroup", "X25519MLKEM768"))),
        *(CryptoAsset("algorithm", g, "nginx.conf", 8, "pq_server_config", None, (("symbol", "ssl_ecdh_curve"),))
          for g in ("x25519", "secp256r1", "X25519MLKEM768")),
    ])
    doc = json.loads(cbom.emit_cbom(tmp_path, (FAKE,)).text)
    _assert_valid(doc)
    names = _by_name(doc)
    tls = names["TLS"]
    assert tls["cryptoProperties"]["protocolProperties"] == {
        "type": "tls", "version": "1.2", "cipherSuites": [{"tlsGroups": ["x25519", "secp256r1", "X25519MLKEM768"]}]}
    assert tls["evidence"]["occurrences"][0]["symbol"] == "ssl_ecdh_curve"
    assert {"name": "aak:settingValue", "value": "X25519:secp256r1:X25519MLKEM768"} in tls["properties"]
    assert {"X25519", "ECDH P-256", "X25519MLKEM768"} <= set(names)


def test_a_generated_key_never_shares_a_certificate_key_s_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The inventory's RSA-2048 key generation (no use stated) and a
    certificate's RSA-2048 key (RSASSA-PKCS1) are different claims, under
    different names; no two components of the fixture CBOM share one."""
    rsa_2048 = Algorithm("RSA-2048", "RSASSA-PKCS1", "signature", parameter_set="2048", nist_quantum_level=0)
    _fake_source(monkeypatch, FAKE, [CryptoAsset("certificate", "svc", "certs/svc.pem", 1, "pq_certs", rsa_2048, (
        ("issuerName", "CN=Example Root"), ("serialNumber", "01")))])
    doc = json.loads(cbom.emit_cbom(_project(tmp_path), (FAKE, *INVENTORY_ONLY)).text)
    names = [c["name"] for c in doc["components"]]
    assert len(names) == len(set(names))
    assert {"RSA-2048", "RSA-2048 key", "EC P-384 key", "RSA key"} <= set(names)

def test_certificates_from_pq_certs_validate(tmp_path: Path) -> None:
    """Once pq_certs exports `crypto_assets`, real certificates written here,
    PEM and DER, give a CBOM that validates, one component per certificate
    with its names, dates and serial in `certificateProperties`."""
    pq_certs = pytest.importorskip("agent_audit_kit.scanners.pq_certs")
    if not hasattr(pq_certs, "crypto_assets"):
        pytest.skip("pq_certs exports no crypto_assets")
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.x509.oid import NameOID

    start = datetime.datetime(2026, 12, 5, tzinfo=datetime.timezone.utc)
    keys = {"ec": ec.generate_private_key(ec.SECP384R1()), "rsa": rsa.generate_private_key(65537, 3072),
            "ed": ed25519.Ed25519PrivateKey.generate()}
    for name, key in keys.items():
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name}.example.test")])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(start)
                .not_valid_after(start + datetime.timedelta(days=90))
                .sign(key, None if name == "ed" else hashes.SHA256()))
        (tmp_path / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (tmp_path / f"{name}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    out = cbom.emit_cbom(tmp_path)
    assert not out.incomplete and "aak:aak:" not in out.text
    doc = json.loads(out.text)
    _assert_valid(doc)
    certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(certs) == 3, "each certificate's PEM and DER copies are one component"
    for cert in certs:
        props = cert["cryptoProperties"]["certificateProperties"]
        assert props["subjectName"].startswith("CN=") and props["notValidAfter"] == "2027-03-05T00:00:00Z"
        assert props.get("serialNumber"), "pq_certs gives the serial the copies are matched on"
        assert sorted(o["location"].rsplit(".", 1)[1] for o in cert["evidence"]["occurrences"]) == ["der", "pem"]


# ---------------------------------------------------------------------------
# No key material
# ---------------------------------------------------------------------------


def _b64url(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")).rstrip(b"=").decode()


def test_no_key_material_reaches_the_cbom(tmp_path: Path) -> None:
    """Keys generated here, written as PEM (PKCS#8, SEC 1, OpenSSH) and as a JWK
    Set with every private member: the CBOM holds their labels and JWK
    algorithms, and not one line of their bodies or one member value."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pems = {
        "keys/server.key": rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()),
        "keys/ec.pem": ec_key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption()),
        "deploy/id_ed25519": ed_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                  serialization.NoEncryption()),
        "keys/server.pub.pem": rsa_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                serialization.PublicFormat.SubjectPublicKeyInfo),
    }
    rn, en = rsa_key.private_numbers(), ec_key.private_numbers()
    members = {
        "n": _b64url(rn.public_numbers.n), "e": _b64url(rn.public_numbers.e), "d": _b64url(rn.d),
        "p": _b64url(rn.p), "q": _b64url(rn.q), "dp": _b64url(rn.dmp1), "dq": _b64url(rn.dmq1),
        "qi": _b64url(rn.iqmp),
    }
    ec_members = {"x": _b64url(en.public_numbers.x), "y": _b64url(en.public_numbers.y), "d": _b64url(en.private_value)}
    jwks = {"keys": [{"kty": "RSA", "alg": "RS256", **members}, {"kty": "EC", "crv": "P-256", "use": "sig", **ec_members}]}
    for rel, data in pems.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    (tmp_path / "jwks.json").write_text(json.dumps(jwks), encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "import jwt\nKEY = " + json.dumps(pems["keys/server.key"].decode()) + "\n"
        "TOKEN = jwt.encode({}, KEY, algorithm='RS256')\n", encoding="utf-8")

    text = cbom.emit_cbom(tmp_path).text
    secrets = [line for data in pems.values() for line in data.decode().splitlines()
               if line and not line.startswith("-----")]
    secrets += [v for v in (*members.values(), *ec_members.values()) if len(v) > 8]
    assert secrets
    assert not [s for s in secrets if s in text]
    assert "-----BEGIN" not in text and "PRIVATE KEY-----" not in text
    names = set(_by_name(json.loads(text)))
    assert {"PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PUBLIC KEY", "RS256", "ECDSA P-256"} <= names


# ---------------------------------------------------------------------------
# The CLI, and the formats that must not move
# ---------------------------------------------------------------------------


def test_the_cli_writes_a_cbom(tmp_path: Path) -> None:
    root = _project(tmp_path)
    res = CliRunner().invoke(cli, ["sbom", str(root), "--format", "cbom"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["specVersion"] == "1.7"
    target = tmp_path / "out.cdx.json"
    res = CliRunner().invoke(cli, ["sbom", str(root), "--format", "cbom", "-o", str(target)])
    assert res.exit_code == 0 and json.loads(target.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


def _masked_15(text: str) -> dict[str, Any]:
    doc = json.loads(text)
    assert doc["specVersion"] == "1.5"
    doc["serialNumber"] = "<serial>"
    doc["metadata"]["timestamp"] = "<timestamp>"
    for tool in doc["metadata"]["tools"]:
        tool["version"] = "<version>"
    return doc


def test_the_cyclonedx_format_is_unchanged(tmp_path: Path) -> None:
    """`--format cyclonedx` on the fixture project with an MCP server added is
    what base 488e757c emitted (serial, timestamp and version masked)."""
    root = _project(tmp_path)
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "."]}}}),
        encoding="utf-8")
    res = CliRunner().invoke(cli, ["sbom", str(root), "--format", "cyclonedx"])
    assert res.exit_code == 0, res.output
    assert _masked_15(res.output) == json.loads(CYCLONEDX_15_GOLDEN.read_text(encoding="utf-8"))
    assert _masked_15(emit_cyclonedx(root)) == _masked_15(res.output)
    assert not [c for c in json.loads(res.output)["components"] if c["type"] == "cryptographic-asset"]


def test_the_inventory_is_a_helper_not_a_scanner() -> None:
    from agent_audit_kit.engine import _OPTIONAL_SCANNERS

    assert not [row for row in _OPTIONAL_SCANNERS if "_crypto_inventory" in row[0]]
    assert not hasattr(_crypto_inventory, "scan")
