"""AAK-PQC-CERT-001 and the certificate inventory (`scanners/pq_certs.py`).

Certificates are built at test time: by a small DER writer below for the shapes
no library will sign (post-quantum keys, crafted lengths), and by `cryptography`
or the `openssl` command for the encodings real tools write. No private key is
ever written into the repository; the ones these tests make live in `tmp_path`.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import _crypto_assets as ca
from agent_audit_kit.scanners import pq_certs

RULE = "AAK-PQC-CERT-001"
FIXTURES = Path(__file__).parent / "fixtures" / "limitations" / RULE

P256, P384, P224, P192 = "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.33", "1.2.840.10045.3.1.1"
K256, BRAINPOOL256 = "1.3.132.0.10", "1.3.36.3.3.2.8.1.1.7"
EC, RSA, ED25519 = "1.2.840.10045.2.1", "1.2.840.113549.1.1.1", "1.3.101.112"


# ---------------------------------------------------------------------------
# A DER writer, enough for a certificate
# ---------------------------------------------------------------------------

def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes((tag, n)) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(size))) + size + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for value in [40 * arcs[0] + arcs[1], *arcs[2:]]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def name(cn: str, extra: int = 0) -> bytes:
    rdns = [tlv(0x31, seq(oid("2.5.4.6"), tlv(0x13, b"US")))]
    rdns += [tlv(0x31, seq(oid("2.5.4.11"), tlv(0x0C, f"unit {i}".encode()))) for i in range(extra)]
    rdns.append(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))))
    return seq(*rdns)


def spki(key_oid: str, param: bytes | None = None, key: bytes = b"\x04" + b"\x11" * 64) -> bytes:
    algorithm = seq(oid(key_oid), param) if param is not None else seq(oid(key_oid))
    return seq(algorithm, tlv(0x03, b"\x00" + key))


def ec_key(curve: str) -> bytes:
    return spki(EC, oid(curve))


def rsa_key(bits: int) -> bytes:
    modulus = b"\x00" + b"\xc5" + b"\x01" * (bits // 8 - 1)
    return spki(RSA, tlv(0x05, b""), seq(tlv(0x02, modulus), tlv(0x02, b"\x01\x00\x01")))


def basic_constraints(ca_flag: bool | None) -> bytes:
    inner = seq(tlv(0x01, b"\xff")) if ca_flag else seq()
    return seq(oid("2.5.29.19"), tlv(0x01, b"\xff"), tlv(0x04, inner))


def certificate(
    key: bytes,
    ca_flag: bool | None = True,
    cn: str = "Example Root",
    extensions: tuple[bytes, ...] = (),
    subject: bytes | None = None,
    issuer: str = "Example Root",
) -> bytes:
    exts = list(extensions)
    if ca_flag is not None:
        exts.append(basic_constraints(ca_flag))
    validity = seq(tlv(0x17, b"260101000000Z"), tlv(0x18, b"20361201000000Z"))
    sig_alg = seq(oid("1.2.840.10045.4.3.2"))
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")),
        tlv(0x02, b"\x01"),
        sig_alg,
        name(issuer),
        validity,
        subject if subject is not None else name(cn),
        key,
        *([tlv(0xA3, seq(*exts))] if exts else []),
    )
    return seq(tbs, sig_alg, tlv(0x03, b"\x00" + b"\x22" * 8))


def pem(der: bytes, label: str = "CERTIFICATE") -> str:
    body = base64.b64encode(der).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"


def _write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_bytes(content.encode("utf-8"))  # exact bytes: the cap test counts them
    return path


def _ids(root: Path) -> list[str]:
    return [f.rule_id for f in pq_certs.scan(root)[0]]


# ---------------------------------------------------------------------------
# The registry entry
# ---------------------------------------------------------------------------

def test_the_rule_is_info_transport_security_and_says_what_it_reads() -> None:
    rule = RULES[RULE]
    assert rule.severity == Severity.INFO
    assert rule.category == Category.TRANSPORT_SECURITY
    assert "<" not in rule.title
    assert "15 March 2027" in rule.description and "CIAD-2026-0063" in rule.description
    text = " ".join((rule.title, rule.description, rule.remediation, rule.limitations)).lower()
    assert "p-256 is broken" not in text and "quantum-safe" not in text
    assert "no break of p-256 has been published" in text
    assert "1,000,000 bytes" in rule.limitations
    assert not rule.owasp_mcp_references and not rule.cve_references


def test_the_scanner_is_registered_after_a2a_protocol() -> None:
    from agent_audit_kit import engine

    names = [row[0] for row in engine._OPTIONAL_SCANNERS]
    assert names[names.index("a2a_protocol") + 1] == "pq_certs"


# ---------------------------------------------------------------------------
# What fires
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("curve", "spelled"), [
    (P256, "P-256 (prime256v1)"), (K256, "secp256k1"), (P224, "P-224 (secp224r1)"), (P192, "P-192 (prime192v1)"),
])
def test_a_ca_certificate_on_p256_or_a_smaller_curve_is_reported(tmp_path: Path, curve: str, spelled: str) -> None:
    _write(tmp_path, "certs/ca.pem", "# root\n" + pem(certificate(ec_key(curve))))
    findings, files = pq_certs.scan(tmp_path)
    assert files == {"certs/ca.pem"}
    assert len(findings) == 1
    finding = findings[0]
    assert (finding.rule_id, finding.file_path, finding.line_number) == (RULE, "certs/ca.pem", 2)
    assert finding.evidence == (
        f"CA certificate (basicConstraints cA TRUE) with an ECDSA key on {spelled}: "
        "subject C=US, CN=Example Root, valid until 2036-12-01T00:00:00Z"
    )


@pytest.mark.parametrize("key", [
    ec_key(P384), ec_key("1.3.132.0.35"), ec_key(BRAINPOOL256), rsa_key(2048), spki(ED25519, key=b"\x01" * 32),
    spki("2.16.840.1.101.3.4.3.17", key=b"\x01" * 1312),
], ids=["p384", "p521", "brainpool256", "rsa2048", "ed25519", "ml-dsa-44"])
def test_a_ca_certificate_on_any_other_key_is_not_reported(tmp_path: Path, key: bytes) -> None:
    _write(tmp_path, "ca.pem", pem(certificate(key)))
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert dict(asset.properties)["aak:ca"] == "true"
    assert _ids(tmp_path) == []


@pytest.mark.parametrize("ca_flag", [False, None], ids=["cA-false", "no-basicConstraints"])
def test_a_p256_certificate_that_is_not_a_ca_is_not_reported(tmp_path: Path, ca_flag: bool | None) -> None:
    _write(tmp_path, "leaf.crt", pem(certificate(ec_key(P256), ca_flag=ca_flag)))
    assert _ids(tmp_path) == []
    assert pq_certs.crypto_assets(tmp_path)[0].algorithm == ca.x509_key_algorithm(EC, P256)


def alt_names(*entries: bytes) -> bytes:
    return seq(oid("2.5.29.17"), tlv(0x04, seq(*entries)))


LOCALHOST, LOOPBACK_V4, LOOPBACK_V6 = tlv(0x82, b"localhost"), tlv(0x87, bytes((127, 0, 0, 1))), tlv(0x87, bytes(15) + b"\x01")


@pytest.mark.parametrize("extensions", [(), (alt_names(LOCALHOST, LOOPBACK_V4, LOOPBACK_V6),),
                                        (alt_names(tlv(0x82, b"api.localhost")),)], ids=["cn", "san", "dot-localhost"])
def test_a_self_signed_localhost_certificate_is_inventoried_not_reported(tmp_path: Path, extensions: tuple[bytes, ...]) -> None:
    """`openssl req -x509` sets cA TRUE under the stock openssl.cnf, so self-signed
    localhost test certificates carry it."""
    der = certificate(ec_key(P256), cn="localhost", issuer="localhost", extensions=extensions)
    _write(tmp_path, "tls/localhost.crt", pem(der))
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert _ids(tmp_path) == []
    props = dict(asset.properties)
    assert (props["aak:ca"], props["aak:selfIssued"], props["aak:loopbackOnly"]) == ("true", "true", "true")


@pytest.mark.parametrize("why", ["issued by another", "a public name beside localhost", "an email name"])
def test_a_localhost_ca_is_reported_when_it_is_not_self_issued_or_names_more(tmp_path: Path, why: str) -> None:
    extensions = {
        "issued by another": (),
        "a public name beside localhost": (alt_names(LOCALHOST, tlv(0x82, b"mcp.example.com")),),
        "an email name": (alt_names(LOCALHOST, tlv(0x81, b"ops@example.com")),),
    }[why]
    issuer = "Example Root" if why == "issued by another" else "localhost"
    der = certificate(ec_key(P256), cn="localhost", issuer=issuer, extensions=extensions)
    _write(tmp_path, "ca.pem", pem(der))
    assert _ids(tmp_path) == [RULE], why


@pytest.mark.parametrize(("count", "reported"), [(10, 10), (11, 0)])
def test_self_issued_roots_in_a_trust_store_are_inventoried_not_reported(tmp_path: Path, count: int, reported: int) -> None:
    roots = "".join(pem(certificate(ec_key(P256), cn=f"Root {i}", issuer=f"Root {i}")) for i in range(count))
    _write(tmp_path, "vendor_certs/certifi/cacert.pem", roots)
    assert len(_ids(tmp_path)) == reported
    assets = pq_certs.crypto_assets(tmp_path)
    assert len(assets) == count
    assert {dict(a.properties)["aak:trustStoreRoot"] for a in assets} == {"true" if count >= 11 else "false"}


def _roots(count: int, curve: str = P256) -> list[bytes]:
    return [certificate(ec_key(curve), cn=f"Root {i}", issuer=f"Root {i}") for i in range(count)]


@pytest.mark.parametrize(("count", "reported"), [(10, 10), (11, 0)])
def test_a_trust_store_split_one_root_per_file_is_inventoried_not_reported(
    tmp_path: Path, count: int, reported: int,
) -> None:
    """A Matter PAA directory: about 100 self-issued P-256 roots, one `.pem` each."""
    for i, der in enumerate(_roots(count)):
        _write(tmp_path, f"credentials/paa-root-certs/root-{i}.pem", pem(der))
    assert len(_ids(tmp_path)) == reported
    flags = {dict(a.properties)["aak:trustStoreRoot"] for a in pq_certs.crypto_assets(tmp_path)}
    assert flags == {"true" if count >= 11 else "false"}


def test_a_split_store_is_counted_per_directory_and_spares_its_intermediates(tmp_path: Path) -> None:
    for i, der in enumerate(_roots(6)):
        _write(tmp_path, f"store/root-{i}.pem", pem(der))
        _write(tmp_path, f"store/more/root-{i}.pem", pem(der))
    assert len(_ids(tmp_path)) == 12
    for i, der in enumerate(_roots(5)):
        _write(tmp_path, f"store/extra-{i}.crt", der)
    _write(tmp_path, "store/issuing.pem", pem(certificate(ec_key(P256), cn="Issuing CA", issuer="Root 0")))
    findings, _ = pq_certs.scan(tmp_path)
    assert sorted(f.file_path for f in findings) == ["store/issuing.pem"] + [f"store/more/root-{i}.pem" for i in range(6)]


def test_the_public_root_table_names_its_certifi_versions_and_date() -> None:
    data = json.loads(pq_certs._PUBLIC_ROOTS_PATH.read_text(encoding="utf-8"))
    assert data["derived"] == "2026-12-05"
    assert [(s["package"], s["version"], s["certificates"]) for s in data["sources"]] == [
        ("certifi", "2024.08.30", 151), ("certifi", "2026.10.23", 118),
    ]
    assert set(data["curves"]) == set(pq_certs.REPORTED_CURVES)
    roots = data["roots"]
    assert len(roots) == 4 and [r["sha256"] for r in roots] == sorted(r["sha256"] for r in roots)
    for root in roots:
        assert len(root["sha256"]) == 64 and root["sha256"] == root["sha256"].lower()
        assert root["curve"] in pq_certs.REPORTED_CURVES and root["certifi"]
    assert pq_certs.public_roots() == frozenset(r["sha256"] for r in roots)
    by_subject = {r["subject"]: r for r in roots}
    assert by_subject["C=US, O=Amazon, CN=Amazon Root CA 3"]["sha256"] == (
        "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4"
    )


def test_the_public_root_table_is_what_the_installed_certifi_gives() -> None:
    certifi = pytest.importorskip("certifi")
    data = json.loads(pq_certs._PUBLIC_ROOTS_PATH.read_text(encoding="utf-8"))
    version = certifi.__version__
    if version not in {s["version"] for s in data["sources"]}:
        pytest.skip(f"certifi {version} is not a version the table was derived from")
    text = Path(certifi.where()).read_text(encoding="utf-8")
    derived = set()
    for _, der in pq_certs._pem_blocks(text):
        cert = pq_certs.parse_certificate(der)
        if cert is not None and cert.algorithm is not None and cert.algorithm.curve in pq_certs.REPORTED_CURVES:
            derived.add(cert.fingerprint)
    assert derived == {r["sha256"] for r in data["roots"] if version in r["certifi"]}


def test_a_vendored_public_root_is_inventoried_not_reported(tmp_path: Path) -> None:
    certifi = pytest.importorskip("certifi")
    text = Path(certifi.where()).read_text(encoding="utf-8")
    amazon = [der for _, der in pq_certs._pem_blocks(text)
              if hashlib.sha256(der).hexdigest() == "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4"]
    if not amazon:
        pytest.skip("this certifi does not carry Amazon Root CA 3")
    _write(tmp_path, "cacerts/AmazonRootCA3.pem", pem(amazon[0]))
    assert _ids(tmp_path) == []
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert dict(asset.properties)["aak:publicRoot"] == "true"


def test_a_root_whose_fingerprint_is_listed_stands_down(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    der = certificate(ec_key(P256))
    _write(tmp_path, "cacerts/root.pem", pem(der))
    assert _ids(tmp_path) == [RULE]
    monkeypatch.setattr(pq_certs, "public_roots", lambda: frozenset({hashlib.sha256(der).hexdigest()}))
    assert _ids(tmp_path) == []


@pytest.mark.parametrize("folder", [
    "tests", "test", "testing", "fixtures", "fixture", "examples", "example", "samples", "sample", "demo", "demos",
    "testdata", "e2e", "__tests__", "mocks", "pkg/server/testdata/tls",
])
def test_a_ca_on_a_not_deployed_path_is_inventoried_not_reported(tmp_path: Path, folder: str) -> None:
    _write(tmp_path, f"{folder}/ca.pem", pem(certificate(ec_key(P256))))
    assert _ids(tmp_path) == []
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert dict(asset.properties)["aak:notDeployedPath"] == "true"


@pytest.mark.parametrize("folder", ["certs", "deploy/tls", "latest", "attestation", "testimonials-site/certs"])
def test_a_ca_on_a_deployed_path_is_still_reported(tmp_path: Path, folder: str) -> None:
    _write(tmp_path, f"{folder}/ca.pem", pem(certificate(ec_key(P256))))
    assert _ids(tmp_path) == [RULE]


def test_an_intermediate_in_a_large_bundle_is_still_reported(tmp_path: Path) -> None:
    roots = "".join(pem(certificate(rsa_key(2048), cn=f"Root {i}", issuer=f"Root {i}")) for i in range(11))
    intermediate = pem(certificate(ec_key(P256), cn="Issuing CA 2", issuer="Root 0"))
    _write(tmp_path, "chain.pem", roots + intermediate)
    findings, _ = pq_certs.scan(tmp_path)
    assert [f.evidence.split("subject ")[1].split(",")[1].strip() for f in findings] == ["CN=Issuing CA 2"]


def test_explicit_curve_parameters_are_inventoried_not_reported(tmp_path: Path) -> None:
    _write(tmp_path, "ca.pem", pem(certificate(spki(EC, seq(tlv(0x02, b"\x01"))))))
    assert _ids(tmp_path) == []
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert asset.algorithm is None
    assert dict(asset.properties)["aak:ellipticCurveOid"] == "explicit"


def test_each_block_of_a_bundle_is_placed_on_its_begin_line(tmp_path: Path) -> None:
    text = pem(certificate(rsa_key(2048))) + pem(certificate(ec_key(P256), cn="A")) + pem(certificate(ec_key(P256), cn="B"))
    _write(tmp_path, "bundle.pem", text)
    findings, _ = pq_certs.scan(tmp_path)
    begins = [i + 1 for i, line in enumerate(text.splitlines()) if line.startswith("-----BEGIN")]
    assert [f.line_number for f in findings] == begins[1:]
    assert ["CN=A" in findings[0].evidence, "CN=B" in findings[1].evidence] == [True, True]


@pytest.mark.parametrize("label", ["TRUSTED CERTIFICATE", "X509 CERTIFICATE"])
def test_the_other_certificate_labels_are_read(tmp_path: Path, label: str) -> None:
    _write(tmp_path, "ca.pem", pem(certificate(ec_key(P256)), label))
    assert _ids(tmp_path) == [RULE]


@pytest.mark.parametrize("rel", ["ca.der", "ca.crt", "ca.cer"])
def test_a_der_certificate_is_read_where_the_name_says_so(tmp_path: Path, rel: str) -> None:
    _write(tmp_path, rel, certificate(ec_key(P256)))
    findings, _ = pq_certs.scan(tmp_path)
    assert [(f.rule_id, f.line_number) for f in findings] == [(RULE, None)]
    assert dict(pq_certs.crypto_assets(tmp_path)[0].properties)["aak:encoding"] == "DER"


def test_der_in_a_pem_named_file_and_pem_in_other_files_are_not_read(tmp_path: Path) -> None:
    _write(tmp_path, "ca.pem", certificate(ec_key(P256)))
    text = pem(certificate(ec_key(P256)))
    _write(tmp_path, "k8s/secret.yaml", "data:\n  ca.crt: |\n" + "".join(f"    {line}\n" for line in text.splitlines()))
    _write(tmp_path, "certs.txt", text)
    _write(tmp_path, "ca.key.txt", text)
    findings, files = pq_certs.scan(tmp_path)
    assert findings == [] and files == {"ca.pem"}


def test_vendored_trees_and_claude_worktrees_are_skipped(tmp_path: Path) -> None:
    text = pem(certificate(ec_key(P256)))
    for rel in ("node_modules/pkg/ca.pem", ".venv/lib/ca.pem", ".claude/worktrees/x/ca.pem"):
        _write(tmp_path, rel, text)
    assert pq_certs.scan(tmp_path) == ([], set())


def test_a_file_that_also_holds_a_private_key_is_left_to_secret_005(tmp_path: Path) -> None:
    # A stand-in key body, built here: SECRET-005 reports a key header in a `.pem` by itself.
    key = "-----BEGIN EC PRIVATE KEY-----\n" + "QUFB" * 30 + "\n-----END EC PRIVATE KEY-----\n"
    _write(tmp_path, "server.pem", key + pem(certificate(ec_key(P256))))
    assert _ids(tmp_path) == []
    assert len(pq_certs.crypto_assets(tmp_path)) == 1
    ids = {f.rule_id for f in run_scan(project_root=tmp_path, rules=[RULE, "AAK-SECRET-005"]).findings}
    assert ids == {"AAK-SECRET-005"}


def test_every_pem_name_read_is_one_secret_005_reads_a_bare_key_header_in() -> None:
    from agent_audit_kit.scanners.secret_exposure import CERTIFICATE_EXTENSIONS, PEM_KEY_EXTENSIONS

    assert pq_certs._PEM_SUFFIXES <= CERTIFICATE_EXTENSIONS | PEM_KEY_EXTENSIONS


def test_the_cap_is_one_million_bytes(tmp_path: Path) -> None:
    block = pem(certificate(ec_key(P256)))
    pad = "#" * (1_000_000 - len(block) - 1) + "\n"
    _write(tmp_path, "at-cap.pem", pad + block)
    _write(tmp_path, "over-cap.pem", "#" + pad + block)
    assert (tmp_path / "at-cap.pem").stat().st_size == 1_000_000
    findings, files = pq_certs.scan(tmp_path)
    assert [f.file_path for f in findings] == ["at-cap.pem"] and files == {"at-cap.pem"}


# ---------------------------------------------------------------------------
# The inventory
# ---------------------------------------------------------------------------

_PQ_KEYS = {
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "ML-DSA", 2),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "ML-DSA", 3),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "ML-DSA", 5),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "ML-KEM", 1),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "ML-KEM", 3),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "ML-KEM", 5),
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", "SLH-DSA", 1),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", "SLH-DSA", 3),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", "SLH-DSA", 5),
    "2.16.840.1.101.3.4.3.35": ("SLH-DSA-SHA2-128s", "SLH-DSA", 1),
    "2.16.840.1.101.3.4.3.46": ("SLH-DSA-SHAKE-256f", "SLH-DSA", 5),
}


@pytest.mark.parametrize("key_oid", sorted(_PQ_KEYS))
def test_post_quantum_keys_are_named_from_their_rfc_oids(tmp_path: Path, key_oid: str) -> None:
    _write(tmp_path, "pq.crt", pem(certificate(spki(key_oid, key=b"\x01" * 64))))
    assert _ids(tmp_path) == []
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert asset.algorithm is not None
    assert (asset.algorithm.name, asset.algorithm.family, asset.algorithm.nist_quantum_level) == _PQ_KEYS[key_oid]
    assert not asset.algorithm.quantum_vulnerable
    assert dict(asset.properties)["aak:publicKeyAlgorithmOid"] == key_oid


def test_an_unknown_key_oid_is_kept_by_its_oid(tmp_path: Path) -> None:
    _write(tmp_path, "x.pem", pem(certificate(spki("1.3.6.1.4.1.99999.1.2"))))
    (asset,) = pq_certs.crypto_assets(tmp_path)
    assert asset.algorithm is None
    assert dict(asset.properties)["aak:publicKeyAlgorithmOid"] == "1.3.6.1.4.1.99999.1.2"


def test_every_certificate_is_inventoried_with_cyclonedx_property_names(tmp_path: Path) -> None:
    rsa_der = certificate(rsa_key(3072), ca_flag=False, cn="svc")
    _write(tmp_path, "b/rsa.crt", pem(rsa_der))
    first = pem(certificate(ec_key(P384)))
    _write(tmp_path, "a/ca.pem", first + pem(certificate(ec_key(P256), cn="Sub")))
    second = len(first.splitlines()) + 1
    assets = pq_certs.crypto_assets(tmp_path)
    assert [(a.path, a.line, a.name) for a in assets] == [("a/ca.pem", 1, "Example Root"), ("a/ca.pem", second, "Sub"),
                                                          ("b/rsa.crt", 1, "svc")]
    rsa_asset = assets[2]
    assert rsa_asset.asset_type == "certificate" and rsa_asset.source == "pq_certs"
    assert rsa_asset.algorithm is not None and rsa_asset.algorithm.name == "RSA-3072"
    props = dict(rsa_asset.properties)
    assert props == {
        "aak:ca": "false",
        "aak:encoding": "PEM",
        "aak:loopbackOnly": "false",
        "aak:notDeployedPath": "false",
        "aak:publicRoot": "false",
        "aak:selfIssued": "false",
        "aak:sha256Fingerprint": hashlib.sha256(rsa_der).hexdigest(),
        "aak:trustStoreRoot": "false",
        "aak:publicKeyAlgorithmOid": RSA,
        "aak:rsaModulusBits": "3072",
        "certificateFileExtension": "crt",
        "certificateFormat": "X.509",
        "issuerName": "C=US, CN=Example Root",
        "notValidAfter": "2036-12-01T00:00:00Z",
        "notValidBefore": "2026-01-01T00:00:00Z",
        "serialNumber": "01",
        "subjectName": "C=US, CN=svc",
    }
    assert list(rsa_asset.properties) == sorted(rsa_asset.properties)


@pytest.mark.parametrize(("content", "shown"), [
    (b"\x01", "01"),
    (b"\x5a\x17", "5A17"),
    (b"\x00\x8a\x01", "8A01"),
    (b"\x0f\xff", "0FFF"),
    (b"\xff", "-01"),
    (b"\x80\x00", "-8000"),
    (b"\x01" * 32, "01" * 32),
    (b"\x01" * 33, None),
    (b"", None),
])
def test_a_serial_is_shown_as_openssl_prints_it(content: bytes, shown: str | None) -> None:
    assert pq_certs._serial(content) == shown


def test_the_fixture_serial_matches_openssl(tmp_path: Path) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command")
    fixture = FIXTURES / "positive" / "certs" / "ca.crt"
    printed = subprocess.run([openssl, "x509", "-in", str(fixture), "-noout", "-serial"],
                             check=True, capture_output=True, text=True).stdout.strip()
    (asset,) = pq_certs.crypto_assets(FIXTURES / "positive")
    assert printed == "serial=" + dict(asset.properties)["serialNumber"]


def test_serials_cryptography_writes_read_back_as_its_value() -> None:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "s")])
    for serial in (1, 0x80, 0xFFFF, x509.random_serial_number(), (1 << 159) - 1):
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(serial).not_valid_before(datetime.datetime(2026, 1, 1))
                .not_valid_after(datetime.datetime(2027, 1, 1)).sign(key, hashes.SHA256()))
        mine = pq_certs.parse_certificate(cert.public_bytes(serialization.Encoding.DER))
        assert mine is not None and mine.serial is not None and int(mine.serial, 16) == serial


def test_the_new_algorithms_use_cyclonedx_spellings() -> None:
    import json

    schema = Path(__file__).parent / "fixtures" / "cyclonedx" / "cryptography-defs.schema.json"
    defs = json.loads(schema.read_text())["definitions"]
    algorithms = list(ca.X509_KEY_ALGORITHMS.values())
    algorithms += [ca.x509_key_algorithm(EC, curve) for curve in ca.X509_CURVES]  # type: ignore[misc]
    algorithms += [ca.x509_key_algorithm(RSA, rsa_bits=2048), ca.x509_key_algorithm("1.2.840.113549.1.1.10")]  # type: ignore[list-item]
    for algorithm in algorithms:
        assert algorithm is not None
        assert algorithm.family in defs["algorithmFamiliesEnum"]["enum"], algorithm
        assert algorithm.curve is None or algorithm.curve in defs["ellipticCurvesEnum"]["enum"], algorithm


# ---------------------------------------------------------------------------
# The reader's limits: nothing it is given recurses, and malformed DER is skipped
# ---------------------------------------------------------------------------

# A whole certificate's content, re-wrapped below with a five-byte length.
_TBS_ETC = certificate(ec_key(P256))[4:]


@pytest.mark.parametrize(("der", "why"), [
    (b"", "empty"),
    (b"\x30\x84\xff\xff\xff\xff" + b"\x00" * 16, "a length past the end"),
    (b"\x30\x85" + len(_TBS_ETC).to_bytes(5, "big") + _TBS_ETC, "a length of five bytes"),
    (b"\x30\x80" + certificate(ec_key(P256))[2:] + b"\x00\x00", "an indefinite length"),
    (b"\x3f\x81\x01\x00", "a high-number tag"),
    (certificate(ec_key(P256))[:-5], "truncated"),
    (seq(seq(tlv(0x02, b"\x01"))), "too few fields"),
    (b"\x30\x84\x00\x00\x00\x05" * 2, "lengths that do not nest"),
], ids=lambda value: value if isinstance(value, str) else None)
def test_malformed_der_is_skipped_without_raising(der: bytes, why: str) -> None:
    assert pq_certs.parse_certificate(der) is None, why


def test_deep_nesting_is_rejected_without_recursing() -> None:
    depth = 200_000
    der = b"".join(b"\x30\x84" + (5 * (depth - i - 1)).to_bytes(4, "big") for i in range(depth))
    started = time.process_time()
    assert pq_certs.parse_certificate(der) is None
    assert time.process_time() - started < 0.5


def test_an_oversized_oid_is_not_decoded() -> None:
    assert pq_certs._oid(b"\x81" * 64 + b"\x01") is None
    assert pq_certs._oid(b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01") == RSA
    assert pq_certs._oid(b"\x2b\x06\x01\x04\x01\x86\x8d\x1f\x01") == "1.3.6.1.4.1.99999.1"


def test_a_long_name_is_cut_at_its_cap() -> None:
    cert = pq_certs.parse_certificate(certificate(ec_key(P256), subject=name("x", extra=5_000)))
    assert cert is not None
    assert cert.subject.endswith("...")
    assert len(cert.subject) == pq_certs._MAX_NAME_CHARS + 3


def test_basic_constraints_after_many_extensions_is_found() -> None:
    other = seq(oid("2.5.29.14"), tlv(0x04, tlv(0x04, b"\x01" * 20)))
    cert = pq_certs.parse_certificate(certificate(ec_key(P256), extensions=(other,) * 2_000))
    assert cert is not None and cert.ca is True


def test_headers_with_no_end_cost_one_pass(tmp_path: Path) -> None:
    _write(tmp_path, "x.pem", "-----BEGIN CERTIFICATE-----\n" * 30_000)
    started = time.process_time()
    assert pq_certs.scan(tmp_path) == ([], {"x.pem"})
    assert time.process_time() - started < 1.0


def test_a_block_whose_end_names_another_label_or_is_not_base64_is_skipped(tmp_path: Path) -> None:
    der = certificate(ec_key(P256))
    body = base64.b64encode(der).decode()
    _write(tmp_path, "a.pem", f"-----BEGIN CERTIFICATE-----\n{body}\n-----END PUBLIC KEY-----\n")
    _write(tmp_path, "b.pem", f"-----BEGIN CERTIFICATE-----\n{body[:40]}!{body[40:]}\n-----END CERTIFICATE-----\n")
    assert _ids(tmp_path) == []


# ---------------------------------------------------------------------------
# Certificates real tools write
# ---------------------------------------------------------------------------

def test_certificates_cryptography_writes_parse_as_it_reads_them(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.x509.oid import NameOID

    keys = {
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "p384": ec.generate_private_key(ec.SECP384R1()),
        "k256": ec.generate_private_key(ec.SECP256K1()),
        "rsa": rsa.generate_private_key(65537, 2048),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
    }
    reported = set()
    for label, key in keys.items():
        for is_ca in (True, False):
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{label} {is_ca}")])
            builder = (
                x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2030, 1, 1))
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            )
            signed = builder.sign(key, None if label == "ed25519" else hashes.SHA256())
            der = signed.public_bytes(serialization.Encoding.DER)
            mine = pq_certs.parse_certificate(der)
            assert mine is not None and mine.ca is is_ca and mine.not_after == "2030-01-01T00:00:00Z"
            assert mine.common_name == f"{label} {is_ca}"
            if label == "rsa":
                assert mine.rsa_bits == 2048
            _write(tmp_path, f"{label}-{is_ca}.pem", signed.public_bytes(serialization.Encoding.PEM).decode())
    for finding in pq_certs.scan(tmp_path)[0]:
        reported.add(finding.file_path)
    assert reported == {"p256-True.pem", "k256-True.pem"}


def test_a_certificate_openssl_writes_is_read_in_both_encodings(tmp_path: Path) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command")
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    project = tmp_path / "proj"
    project.mkdir()
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key_dir / "ca.key"), "-out", str(project / "ca.crt"), "-subj", "/CN=Lab Root",
         "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE"],
        check=True, capture_output=True,
    )
    subprocess.run([openssl, "x509", "-in", str(project / "ca.crt"), "-outform", "der", "-out", str(project / "ca.der")],
                   check=True, capture_output=True)
    findings, _ = pq_certs.scan(project)
    assert [(f.file_path, f.line_number) for f in findings] == [("ca.crt", 1), ("ca.der", None)]
    assert all("subject CN=Lab Root" in f.evidence for f in findings)


# ---------------------------------------------------------------------------
# Through the engine
# ---------------------------------------------------------------------------

def test_the_limitation_fixtures_hold_only_public_certificates() -> None:
    for path in FIXTURES.rglob("*"):
        if path.is_file():
            assert "PRIVATE KEY" not in path.read_text(encoding="utf-8"), path


def test_run_scan_reports_the_rule_and_the_evidence_survives_redaction() -> None:
    result = run_scan(project_root=FIXTURES / "positive", rules=[RULE])
    (finding,) = [f for f in result.findings if f.rule_id == RULE]
    assert finding.evidence.startswith("CA certificate (basicConstraints cA TRUE) with an ECDSA key on P-256")
    assert "***" not in finding.evidence
