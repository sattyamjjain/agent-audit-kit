"""The shared crypto vocabulary names things exactly as the standards do."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.scanners import _crypto_assets as ca

# CycloneDX 1.7 cryptography-defs.schema.json algorithmFamiliesEnum and
# ellipticCurvesEnum values this module uses, copied from the schema
# (CycloneDX/specification, schema/cryptography-defs.schema.json).
CDX_FAMILIES = {
    "ECDH", "ECDSA", "EdDSA", "FFDH", "HMAC", "ML-DSA", "ML-KEM",
    "RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS",
}
CDX_CURVES = {
    "nist/P-256", "nist/P-384", "nist/P-521", "other/Curve25519",
    "other/Curve448", "other/Ed25519", "other/Ed448", "secg/secp256k1",
}
CDX_PRIMITIVES = {
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke",
    "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap", "other", "unknown",
}


def _all_algorithms() -> list[ca.Algorithm]:
    algs = list(ca.JOSE_ALGS.values())
    for group in ca.TLS_GROUPS.values():
        algs.extend(group.components)
    return algs


def test_every_algorithm_uses_cyclonedx_spellings() -> None:
    for alg in _all_algorithms():
        assert alg.family in CDX_FAMILIES, alg
        assert alg.primitive in CDX_PRIMITIVES, alg
        assert alg.curve is None or alg.curve in CDX_CURVES, alg


def test_vendored_schema_agrees_when_present() -> None:
    ref = Path(__file__).resolve().parent / "fixtures" / "cyclonedx" / "cryptography-defs.schema.json"
    if not ref.is_file():
        pytest.skip("schema not vendored")
    defs = json.loads(ref.read_text())["definitions"]
    assert CDX_FAMILIES <= set(defs["algorithmFamiliesEnum"]["enum"])
    assert CDX_CURVES <= set(defs["ellipticCurvesEnum"]["enum"])


@pytest.mark.parametrize(
    "token,name,pq",
    [
        ("X25519MLKEM768", "X25519MLKEM768", True),
        ("x25519mlkem768", "X25519MLKEM768", True),
        ("tls.X25519MLKEM768", "X25519MLKEM768", True),
        ("SecP256r1MLKEM768", "SecP256r1MLKEM768", True),
        ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024", True),
        ("MLKEM1024", "MLKEM1024", True),
        ("prime256v1", "secp256r1", False),
        ("P-256", "secp256r1", False),
        ("tls.CurveP256", "secp256r1", False),
        ("CurveP384", "secp384r1", False),
        ("X25519", "x25519", False),
        ("tls.X25519", "x25519", False),
        ("ffdhe2048", "ffdhe2048", False),
    ],
)
def test_group_spellings(token: str, name: str, pq: bool) -> None:
    group = ca.tls_group(token)
    assert group is not None and group.name == name and group.post_quantum is pq


def test_rfc_10024_code_points() -> None:
    assert ca.tls_group("X25519MLKEM768").codepoint == 0x11EC
    assert ca.tls_group("SecP256r1MLKEM768").codepoint == 0x11EB
    assert ca.tls_group("SecP384r1MLKEM1024").codepoint == 0x11ED
    assert ca.tls_group("X25519MLKEM768").hybrid
    assert not ca.tls_group("MLKEM768").hybrid


@pytest.mark.parametrize(
    "text,verdict",
    [
        ("X25519:P-256", False),
        ("prime256v1", False),
        ("X25519MLKEM768:X25519", True),
        ("?*X25519MLKEM768 / ?*X25519:?secp256r1", True),
        ("auto", None),
        ("DEFAULT:-X25519MLKEM768", None),
        ("X25519:brainpoolP256r1", None),
        ("", None),
        ("secp384r1, secp521r1", False),
    ],
)
def test_group_list_verdicts(text: str, verdict: bool | None) -> None:
    assert ca.parse_group_list(text).offers_post_quantum is verdict


def test_group_list_records_removals() -> None:
    parsed = ca.parse_group_list("DEFAULT:-X25519MLKEM768")
    assert [g.name for g in parsed.removed] == ["X25519MLKEM768"]
    assert parsed.uses_default


def test_nist_quantum_levels() -> None:
    assert ca.MLKEM768.nist_quantum_level == 3
    assert ca.jose_alg("ML-DSA-44").nist_quantum_level == 2
    assert ca.jose_alg("ML-DSA-87").nist_quantum_level == 5
    assert ca.jose_alg("ES256").quantum_vulnerable
    assert ca.jose_alg("HS256").nist_quantum_level is None
    assert not ca.jose_alg("HS256").quantum_vulnerable


def test_jose_names_are_case_sensitive() -> None:
    assert ca.jose_alg("es256") is None
    assert ca.jose_alg("ES256").curve == "nist/P-256"
    assert ca.jose_alg("ES256K").curve == "secg/secp256k1"


def test_ssh_tables_do_not_overlap() -> None:
    assert not ca.SSH_KEX_POST_QUANTUM & ca.SSH_KEX_CLASSICAL
    assert not ca.SSH_KEX_SIGNALS & (ca.SSH_KEX_POST_QUANTUM | ca.SSH_KEX_CLASSICAL)
    assert "mlkem768x25519-sha256" in ca.SSH_KEX_POST_QUANTUM
