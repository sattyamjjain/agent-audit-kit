"""AAK-PQC-JOSE-001: the JOSE algorithms an A2A Agent Card signs with or allows,
and the a2a_protocol inventory of them (`a2a_protocol.crypto_assets`).

The cards are written here. Their `signatures[]` entries follow A2A v1.0 section
8.4.2 (`AgentCardSignature`: `protected`, a base64url JWS Protected Header;
`signature`; an optional unprotected `header` object).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import a2a_protocol
from agent_audit_kit.scanners._helpers import collecting_refusals

RULE = "AAK-PQC-JOSE-001"
FIXTURES = Path(__file__).parent / "fixtures" / "limitations" / RULE


def protected(alg: str | None, **extra: object) -> str:
    header: dict[str, object] = {"typ": "JOSE", "kid": "k1", **extra}
    if alg is not None:
        header["alg"] = alg
    return base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")


def card(*algs: str, algorithms: list[str] | None = None, **extra: object) -> dict[str, object]:
    data: dict[str, object] = {
        "id": "agent-1",
        "name": "Agent",
        "url": "https://agent.example.com/a2a",
        "authentication": {"type": "apiKey"},
        **extra,
    }
    if algs:
        data["signatures"] = [{"protected": protected(a), "signature": "c2ln"} for a in algs]
    if algorithms is not None:
        data["jwt"] = {"algorithms": algorithms}
    return data


def _write(root: Path, data: object, rel: str = "agent-card.json") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _jose(root: Path) -> list[tuple[int | None, str]]:
    findings, _ = a2a_protocol.scan(root)
    return [(f.line_number, f.evidence) for f in findings if f.rule_id == RULE]


# ---------------------------------------------------------------------------
# The registry entry
# ---------------------------------------------------------------------------

def test_the_rule_is_info_a2a_and_makes_no_claim_it_cannot_keep() -> None:
    rule = RULES[RULE]
    assert rule.severity == Severity.INFO
    assert rule.category == Category.A2A_PROTOCOL
    assert not rule.owasp_mcp_references and not rule.cve_references
    text = " ".join((rule.title, rule.description, rule.remediation, rule.limitations)).lower()
    for claim in ("es256 is broken", "quantum-safe", "hybrid", "a2a requires", "must use ml-dsa"):
        assert claim not in text, claim
    assert "no break of it has been published" in rule.remediation
    assert "8.4.3" in rule.limitations and "65,536" in rule.limitations


# ---------------------------------------------------------------------------
# The four cards the order names
# ---------------------------------------------------------------------------

def test_an_es256_only_card_is_reported_with_its_curve(tmp_path: Path) -> None:
    _write(tmp_path, card("ES256"))
    ((line, evidence),) = _jose(tmp_path)
    assert evidence == "Agent Card names only quantum-vulnerable JOSE algorithms: ES256 (ECDSA on P-256) in signatures[0]"
    raw = (tmp_path / "agent-card.json").read_text()
    assert line == raw[: raw.index(protected("ES256"))].count("\n") + 1


def test_an_rs256_and_es256_card_names_both_once(tmp_path: Path) -> None:
    _write(tmp_path, card("RS256", "ES256", "ES256"))
    ((_, evidence),) = _jose(tmp_path)
    assert evidence == (
        "Agent Card names only quantum-vulnerable JOSE algorithms: RS256 (RSASSA-PKCS1) in signatures[0]; "
        "ES256 (ECDSA on P-256) in signatures[1]"
    )


@pytest.mark.parametrize("pq", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_a_card_that_also_names_ml_dsa_is_not_reported(tmp_path: Path, pq: str) -> None:
    _write(tmp_path, card("ES256", pq))
    assert _jose(tmp_path) == []


def test_an_ml_dsa_only_card_is_not_reported(tmp_path: Path) -> None:
    _write(tmp_path, card("ML-DSA-44"))
    assert _jose(tmp_path) == []


# ---------------------------------------------------------------------------
# What else it reads
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("alg", "described"), [
    ("ES256K", "ECDSA on secp256k1"),
    ("ES384", "ECDSA on P-384"),
    ("ES512", "ECDSA on P-521"),
    ("EdDSA", "EdDSA, curve set by the key"),
    ("Ed25519", "EdDSA on Ed25519"),
    ("PS256", "RSASSA-PSS"),
])
def test_each_classical_signature_algorithm_is_named_with_its_curve(tmp_path: Path, alg: str, described: str) -> None:
    _write(tmp_path, card(alg))
    ((_, evidence),) = _jose(tmp_path)
    assert evidence.endswith(f": {alg} ({described}) in signatures[0]")


def test_an_algorithms_list_is_read_and_none_is_left_to_a2a_006(tmp_path: Path) -> None:
    _write(tmp_path, card(algorithms=["none", "RS256", "ES256"]))
    findings, _ = a2a_protocol.scan(tmp_path)
    ids = sorted(f.rule_id for f in findings)
    assert ids == ["AAK-A2A-006", RULE]
    (evidence,) = [f.evidence for f in findings if f.rule_id == RULE]
    assert evidence.endswith("RS256 (RSASSA-PKCS1) in algorithms; ES256 (ECDSA on P-256) in algorithms")


def test_ml_dsa_in_an_algorithms_list_counts(tmp_path: Path) -> None:
    _write(tmp_path, card("ES256", algorithms=["ES256", "ML-DSA-65"]))
    assert _jose(tmp_path) == []


def test_an_hmac_alg_is_neither_and_does_not_stop_the_rule(tmp_path: Path) -> None:
    _write(tmp_path / "a", card(algorithms=["HS256"]))
    _write(tmp_path / "b", card("ES256", algorithms=["HS256"]))
    assert _jose(tmp_path / "a") == []
    ((_, evidence),) = _jose(tmp_path / "b")
    assert "HS256" not in evidence


@pytest.mark.parametrize("unknown", ["SLH-DSA-SHA2-128s", "es256", "mldsa44"])
def test_a_name_the_registry_does_not_list_leaves_the_card_undecided(tmp_path: Path, unknown: str) -> None:
    _write(tmp_path, card("ES256", algorithms=[unknown]))
    assert _jose(tmp_path) == []


def test_alg_none_in_a_signature_is_left_out(tmp_path: Path) -> None:
    _write(tmp_path, card("ES256", "none"))
    assert len(_jose(tmp_path)) == 1


def test_the_unprotected_header_is_read_when_the_protected_one_names_no_alg(tmp_path: Path) -> None:
    data = card()
    data["signatures"] = [
        {"protected": protected(None), "header": {"alg": "ES256"}, "signature": "c2ln"},
        {"protected": protected(None), "header": {"alg": "ML-DSA-44"}, "signature": "c2ln"},
    ]
    _write(tmp_path / "pq", data)
    data = dict(data, signatures=data["signatures"][:1])  # type: ignore[index]
    _write(tmp_path / "classical", data)
    assert _jose(tmp_path / "pq") == []
    assert len(_jose(tmp_path / "classical")) == 1


@pytest.mark.parametrize("value", ["not base64!", "e30", protected("ES256") + "=", "W10", "_w"])
def test_a_protected_value_that_is_not_a_header_object_names_nothing(tmp_path: Path, value: str) -> None:
    data = card()
    data["signatures"] = [{"protected": value, "signature": "c2ln"}]
    _write(tmp_path, data)
    expected = 1 if value.startswith(protected("ES256")) else 0
    assert len(_jose(tmp_path)) == expected


def test_a_card_with_no_algorithm_is_not_reported(tmp_path: Path) -> None:
    _write(tmp_path, card(jwks_uri="https://agent.example.com/.well-known/jwks.json"))
    assert _jose(tmp_path) == []


def test_an_algorithm_chosen_in_code_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, card())
    (tmp_path / "sign.py").write_text('import jwt\ntoken = jwt.encode(card, key, algorithm="ES256")\n')
    assert _jose(tmp_path) == []


# ---------------------------------------------------------------------------
# The cap on a protected header
# ---------------------------------------------------------------------------

def _padded(length: int) -> str:
    """A protected header of exactly `length` base64url characters naming ES256
    (`length` a multiple of 4, so it encodes a whole number of bytes)."""
    bare = len(json.dumps({"typ": "JOSE", "kid": "k1", "pad": "", "alg": "ES256"}).encode())
    value = protected("ES256", pad="x" * (length * 3 // 4 - bare))
    assert len(value) == length
    return value


def test_a_header_at_the_cap_is_read_and_one_over_it_is_refused(tmp_path: Path) -> None:
    cap = a2a_protocol.MAX_PROTECTED_CHARS
    at_cap = _padded(cap)
    data = card()
    data["signatures"] = [{"protected": at_cap, "signature": "c2ln"}]
    _write(tmp_path / "at", data)
    over = at_cap + "A"
    data = card()
    data["signatures"] = [{"protected": over, "signature": "c2ln"}]
    over_path = _write(tmp_path / "over", data)
    with collecting_refusals() as refused:
        assert len(_jose(tmp_path / "at")) == 1
    assert refused == {}
    with collecting_refusals() as refused:
        assert _jose(tmp_path / "over") == []
    assert list(refused) == [str(over_path)]
    result = run_scan(project_root=tmp_path / "over", rules=[RULE])
    assert [f.rule_id for f in result.findings] == ["AAK-INTERNAL-SCANNER-FAIL"]


def test_a_refused_header_leaves_a_classical_card_undecided(tmp_path: Path) -> None:
    data = card("ES256")
    data["signatures"].append({"protected": "A" * (a2a_protocol.MAX_PROTECTED_CHARS + 1)})  # type: ignore[union-attr]
    _write(tmp_path, data)
    assert _jose(tmp_path) == []


def test_a_header_nested_past_the_json_limit_is_refused_not_raised(tmp_path: Path) -> None:
    deep = base64.urlsafe_b64encode(b"[" * 5_000 + b"]" * 5_000).decode().rstrip("=")
    data = card("ES256")
    data["signatures"].append({"protected": deep, "signature": "c2ln"})  # type: ignore[union-attr]
    path = _write(tmp_path, data)
    with collecting_refusals() as refused:
        assert _jose(tmp_path) == []
    assert list(refused) == [str(path)]


# ---------------------------------------------------------------------------
# The inventory
# ---------------------------------------------------------------------------

def test_crypto_assets_records_each_algorithm_where_the_card_names_it(tmp_path: Path) -> None:
    _write(tmp_path, card("ES256", "ML-DSA-44", algorithms=["RS256", "HS256", "mystery"]))
    assets = a2a_protocol.crypto_assets(tmp_path)
    assert {(a.name, dict(a.properties)["cryptoFunction"], dict(a.properties)["symbol"]) for a in assets} == {
        ("ES256", "sign", "signatures[0]"), ("ML-DSA-44", "sign", "signatures[1]"),
        ("RS256", "verify", "algorithms"), ("HS256", "verify", "algorithms"),
    }
    placed = [(a.path, a.line or 0, a.name) for a in assets]
    assert placed == sorted(placed) and all(line for _, line, _ in placed)
    by_name = {a.name: a for a in assets}
    assert all(a.asset_type == "algorithm" and a.source == "a2a_protocol" for a in assets)
    assert by_name["ES256"].algorithm is not None and by_name["ES256"].algorithm.curve == "nist/P-256"
    assert dict(by_name["ML-DSA-44"].properties)["aak:note"] == a2a_protocol.DUAL_SIGNED_NOTE
    assert dict(by_name["ES256"].properties) == {"cryptoFunction": "sign", "symbol": "signatures[0]"}
    assert all(list(a.properties) == sorted(a.properties) for a in assets)


def test_an_algorithm_both_signed_with_and_allowed_is_recorded_once_per_use(tmp_path: Path) -> None:
    _write(tmp_path, card("ES256", algorithms=["ES256"]))
    assets = a2a_protocol.crypto_assets(tmp_path)
    assert sorted((dict(a.properties)["cryptoFunction"], dict(a.properties)["symbol"]) for a in assets) == [
        ("sign", "signatures[0]"), ("verify", "algorithms"),
    ]


def test_an_ml_dsa_only_card_carries_no_dual_signature_note(tmp_path: Path) -> None:
    _write(tmp_path, card("ML-DSA-87"))
    (asset,) = a2a_protocol.crypto_assets(tmp_path)
    assert asset.name == "ML-DSA-87" and "aak:note" not in dict(asset.properties)


# ---------------------------------------------------------------------------
# Through the engine
# ---------------------------------------------------------------------------

def test_run_scan_reports_the_positive_fixture_and_the_evidence_survives_redaction() -> None:
    result = run_scan(project_root=FIXTURES / "positive", rules=[RULE])
    (finding,) = result.findings
    assert finding.evidence.endswith("ES256 (ECDSA on P-256) in signatures[0]")
    assert finding.line_number is not None
