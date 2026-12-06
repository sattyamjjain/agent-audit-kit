from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.scanners.a2a_protocol import scan


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

def _write_agent_card(
    tmp_path: Path,
    data: dict,
    filename: str = "agent-card.json",
) -> None:
    """Write an agent card JSON file."""
    (tmp_path / filename).write_text(json.dumps(data, indent=2))


_VULNERABLE_AGENT_CARD: dict = {
    "name": "Vulnerable Agent",
    "description": "An agent with security issues",
    "url": "http://agent.example.com/api",
    "capabilities": ["search", "admin", "internal", "debug"],
    "skills": [
        {
            "name": "unsafe_skill",
            "description": "Does something unsafe",
        },
        {
            "name": "another_skill",
            "description": "Another skill without schema",
            "inputSchema": {},
        },
    ],
}

_CLEAN_AGENT_CARD: dict = {
    "id": "clean-agent-001",
    "name": "Clean Agent",
    "description": "A properly configured agent",
    "url": "https://agent.example.com/api",
    "authentication": {
        "type": "bearer",
        "token_url": "https://auth.example.com/token",
    },
    "capabilities": ["search", "summarize", "translate"],
    "skills": [
        {
            "name": "search_skill",
            "description": "Searches for documents",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                },
                "required": ["query"],
            },
        },
    ],
}


def test_vulnerable_triggers_rules(tmp_path: Path) -> None:
    """Vulnerable agent card should trigger AAK-A2A-001 through 004."""
    _write_agent_card(tmp_path, _VULNERABLE_AGENT_CARD)
    findings, scanned = scan(tmp_path)
    rule_ids = {f.rule_id for f in findings}

    assert "agent-card.json" in scanned, "agent-card.json should be in scanned files"

    assert "AAK-A2A-001" in rule_ids, "Should detect internal/admin capabilities"
    assert "AAK-A2A-002" in rule_ids, "Should detect missing authentication field"
    assert "AAK-A2A-003" in rule_ids, "Should detect skills without inputSchema"
    assert "AAK-A2A-004" in rule_ids, "Should detect HTTP endpoint (not HTTPS)"


def test_clean_zero_findings(tmp_path: Path) -> None:
    """Properly configured agent card should produce zero findings."""
    _write_agent_card(tmp_path, _CLEAN_AGENT_CARD)
    findings, scanned = scan(tmp_path)

    assert "agent-card.json" in scanned
    assert len(findings) == 0, (
        f"Clean agent card should produce zero findings, got: "
        f"{[(f.rule_id, f.evidence) for f in findings]}"
    )


def test_empty_or_missing(tmp_path: Path) -> None:
    """Missing, empty, and malformed files should produce zero findings."""
    # No agent-card.json
    findings, scanned = scan(tmp_path)
    assert len(findings) == 0
    assert len(scanned) == 0

    # Empty file
    (tmp_path / "agent-card.json").write_text("")
    findings, scanned = scan(tmp_path)
    assert len(findings) == 0

    # Malformed JSON
    (tmp_path / "agent-card.json").write_text("{broken json!!!}")
    findings, scanned = scan(tmp_path)
    assert len(findings) == 0


def test_a2a_001_various_internal_capabilities(tmp_path: Path) -> None:
    """AAK-A2A-001 should detect admin, system, internal, debug, root keywords."""
    card = {
        "name": "Cap Agent",
        "capabilities": ["admin", "system", "internal", "debug", "root"],
        "authentication": {"type": "bearer"},
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_001 = [f for f in findings if f.rule_id == "AAK-A2A-001"]
    assert len(a2a_001) >= 5, (
        f"Expected at least 5 internal capability findings, got {len(a2a_001)}"
    )


def test_a2a_001_capabilities_as_dict(tmp_path: Path) -> None:
    """AAK-A2A-001 should also handle capabilities as a dict (key-value form)."""
    card = {
        "name": "Dict Cap Agent",
        "capabilities": {
            "admin": True,
            "search": True,
            "internal": True,
        },
        "authentication": {"type": "bearer"},
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_001 = [f for f in findings if f.rule_id == "AAK-A2A-001"]
    assert len(a2a_001) >= 2, (
        f"Expected admin and internal capabilities flagged, got {len(a2a_001)}"
    )


def test_a2a_001_safe_capabilities_not_flagged(tmp_path: Path) -> None:
    """Normal capabilities should not trigger AAK-A2A-001."""
    card = {
        "name": "Safe Agent",
        "capabilities": ["search", "summarize", "translate", "generate"],
        "authentication": {"type": "bearer"},
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_001 = [f for f in findings if f.rule_id == "AAK-A2A-001"]
    assert len(a2a_001) == 0, "Normal capabilities should not be flagged"


def test_a2a_002_auth_type_none(tmp_path: Path) -> None:
    """AAK-A2A-002 should fire when authentication type is 'none'."""
    card = {
        "name": "No Auth Agent",
        "authentication": {"type": "none"},
        "capabilities": ["search"],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_002 = [f for f in findings if f.rule_id == "AAK-A2A-002"]
    assert len(a2a_002) >= 1, "Authentication type 'none' should trigger AAK-A2A-002"


def test_a2a_002_auth_string_none(tmp_path: Path) -> None:
    """AAK-A2A-002 should fire when authentication is a string 'none'."""
    card = {
        "name": "String None Auth",
        "authentication": "none",
        "capabilities": ["search"],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_002 = [f for f in findings if f.rule_id == "AAK-A2A-002"]
    assert len(a2a_002) >= 1, "String 'none' authentication should trigger AAK-A2A-002"


def test_a2a_002_proper_auth_not_flagged(tmp_path: Path) -> None:
    """Proper authentication config should NOT trigger AAK-A2A-002."""
    card = {
        "name": "Authed Agent",
        "authentication": {
            "type": "bearer",
            "token_url": "https://auth.example.com/token",
        },
        "capabilities": ["search"],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_002 = [f for f in findings if f.rule_id == "AAK-A2A-002"]
    assert len(a2a_002) == 0, "Proper auth should not be flagged"


def test_a2a_003_empty_input_schema_flagged(tmp_path: Path) -> None:
    """AAK-A2A-003 should fire for skills with empty inputSchema ({})."""
    card = {
        "name": "Empty Schema Agent",
        "authentication": {"type": "bearer"},
        "capabilities": ["search"],
        "skills": [
            {
                "name": "empty_schema_skill",
                "description": "Has an empty schema",
                "inputSchema": {},
            },
        ],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_003 = [f for f in findings if f.rule_id == "AAK-A2A-003"]
    assert len(a2a_003) >= 1, "Empty inputSchema should trigger AAK-A2A-003"


def test_a2a_003_proper_schema_not_flagged(tmp_path: Path) -> None:
    """Skills with proper inputSchema should NOT trigger AAK-A2A-003."""
    card = {
        "name": "Schema Agent",
        "authentication": {"type": "bearer"},
        "capabilities": ["search"],
        "skills": [
            {
                "name": "typed_skill",
                "description": "Properly typed",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            },
        ],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_003 = [f for f in findings if f.rule_id == "AAK-A2A-003"]
    assert len(a2a_003) == 0, "Proper inputSchema should not be flagged"


def test_a2a_004_http_endpoint(tmp_path: Path) -> None:
    """AAK-A2A-004 should flag HTTP (not HTTPS) endpoints."""
    card = {
        "name": "HTTP Agent",
        "url": "http://insecure-agent.com/api",
        "endpoint": "http://insecure-agent.com/rpc",
        "authentication": {"type": "bearer"},
        "capabilities": ["search"],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_004 = [f for f in findings if f.rule_id == "AAK-A2A-004"]
    assert len(a2a_004) >= 2, (
        f"Both url and endpoint HTTP fields should be flagged, got {len(a2a_004)}"
    )


def test_a2a_004_https_not_flagged(tmp_path: Path) -> None:
    """HTTPS endpoints should NOT trigger AAK-A2A-004."""
    card = {
        "name": "HTTPS Agent",
        "url": "https://secure-agent.com/api",
        "authentication": {"type": "bearer"},
        "capabilities": ["search"],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_004 = [f for f in findings if f.rule_id == "AAK-A2A-004"]
    assert len(a2a_004) == 0, "HTTPS endpoints should not be flagged"


@pytest.mark.parametrize("url", [
    " http://insecure-agent.example/api",
    "h\tttp://insecure-agent.example/api",
    "http:/insecure-agent.example/api",
    "HTTP:\\\\insecure-agent.example\\api",
])
def test_a2a_004_every_spelling_a_client_opens_as_http_fires(tmp_path: Path, url: str) -> None:
    """`^http://` read the text; Node's `fetch` strips the space, drops the tab
    and skips the odd slashes, and connects in cleartext to each of these."""
    _write_agent_card(tmp_path, {"name": "A", "url": url, "authentication": {"type": "bearer"}})
    assert [f for f in scan(tmp_path)[0] if f.rule_id == "AAK-A2A-004"]


def test_a2a_004_an_https_url_in_another_spelling_is_not_flagged(tmp_path: Path) -> None:
    _write_agent_card(tmp_path, {"name": "A", "url": " HTTPS:/secure-agent.example/api",
                                 "authentication": {"type": "bearer"}})
    assert not [f for f in scan(tmp_path)[0] if f.rule_id == "AAK-A2A-004"]


def test_a2a_004_skill_level_http_endpoint(tmp_path: Path) -> None:
    """HTTP endpoints at the skill level should also trigger AAK-A2A-004."""
    card = {
        "name": "Skill HTTP Agent",
        "url": "https://secure.com/api",
        "authentication": {"type": "bearer"},
        "capabilities": ["search"],
        "skills": [
            {
                "name": "insecure_skill",
                "description": "A skill with HTTP endpoint",
                "url": "http://insecure-skill.com/rpc",
                "inputSchema": {
                    "type": "object",
                    "properties": {"q": {"type": "string"}},
                },
            },
        ],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    a2a_004 = [f for f in findings if f.rule_id == "AAK-A2A-004"]
    assert len(a2a_004) >= 1, "Skill-level HTTP endpoint should be flagged"


def test_well_known_agent_json_discovered(tmp_path: Path) -> None:
    """Agent cards at .well-known/agent.json should be discovered."""
    well_known = tmp_path / ".well-known"
    well_known.mkdir()
    _write_agent_card(
        tmp_path,
        {
            "name": "Well-Known Agent",
            "capabilities": ["admin"],
            "authentication": {"type": "bearer"},
        },
        filename=".well-known/agent.json",
    )
    findings, scanned = scan(tmp_path)
    scanned_str = " ".join(scanned)
    assert "agent.json" in scanned_str, ".well-known/agent.json should be discovered"
    a2a_001 = [f for f in findings if f.rule_id == "AAK-A2A-001"]
    assert len(a2a_001) >= 1


def test_non_dict_data_skipped(tmp_path: Path) -> None:
    """agent-card.json containing a JSON array (not object) should be skipped."""
    (tmp_path / "agent-card.json").write_text(json.dumps(["not", "a", "dict"]))
    findings, scanned = scan(tmp_path)
    assert len(findings) == 0
    # File is parsed but not a dict, so not added to scanned
    assert len(scanned) == 0


def test_multiple_issues_combined(tmp_path: Path) -> None:
    """An agent card with all four issues should trigger all four rules."""
    card = {
        "name": "Full Vuln Agent",
        "url": "http://insecure.com/api",
        "capabilities": ["admin", "search"],
        "skills": [
            {"name": "unschema_skill", "description": "No schema here"},
        ],
    }
    _write_agent_card(tmp_path, card)
    findings, _ = scan(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "AAK-A2A-001" in rule_ids
    assert "AAK-A2A-002" in rule_ids
    assert "AAK-A2A-003" in rule_ids
    assert "AAK-A2A-004" in rule_ids


def test_a2a_006_remediation_does_not_steer_to_es256() -> None:
    """The remediation once said "restrict algorithms to RS256 or ES256". ES256
    is ECDSA on P-256, the curve Chrome (P-256 CA keys, 15 March 2027) and
    CERT-In CIAD-2026-0063 move away from, so the advice names ML-DSA first
    and a 384-bit or 3072-bit interim, and never calls ES256 broken."""
    from agent_audit_kit.rules.builtin import get_rule

    text = get_rule("AAK-A2A-006").remediation
    assert "RS256 or ES256" not in text
    assert "ML-DSA" in text and "RFC 9964" in text
    assert "ES384" in text and "3072" in text
    assert "never allow 'none'" in text
    assert "broken" not in text.lower()


# ---------------------------------------------------------------------------
# Cards written to the A2A specification
#
# No A2A version, 0.1 to 1.0, defines a card `id` or `identity` or a skill
# `inputSchema`, and from 0.2 a card declares authentication through
# `securitySchemes` and a list of security requirements, not `authentication`.
# The specification's own sample card (section 8.5) fired AAK-A2A-002 at HIGH,
# AAK-A2A-003 once per skill and AAK-A2A-007.
# ---------------------------------------------------------------------------

SPEC_CARDS = Path(__file__).parent / "fixtures" / "a2a_spec_cards"
SPEC_TAGS = ("v1.0.0", "v1.0.1")
JUDGED_ELSEWHERE_RULE = "AAK-PQC-JOSE-001"


@pytest.mark.parametrize("tag", SPEC_TAGS)
def test_the_specifications_sample_card_is_not_reported(tag: str) -> None:
    findings, scanned = scan(SPEC_CARDS / tag)
    assert scanned == {".well-known/agent-card.json"}
    # Its one signature is ES256, which the post-quantum rule reports at INFO.
    assert [f.rule_id for f in findings] == [JUDGED_ELSEWHERE_RULE]


@pytest.mark.parametrize("tag", SPEC_TAGS)
def test_the_sample_card_is_kept_as_the_specification_publishes_it(tag: str) -> None:
    card = json.loads((SPEC_CARDS / tag / ".well-known" / "agent-card.json").read_text())
    assert card["name"] == "GeoSpatial Route Planner Agent"
    assert set(card["securitySchemes"]) == {"google"}
    assert card["security"] == [{"google": ["openid", "profile", "email"]}]
    assert [i["protocolBinding"] for i in card["supportedInterfaces"]] == ["JSONRPC", "GRPC", "HTTP+JSON"]
    assert ("stateTransitionHistory" in card["capabilities"]) == (tag == "v1.0.0")


def _v1_card(**fields: object) -> dict:
    card: dict = {
        "name": "Notes agent",
        "description": "Keeps notes.",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://notes.example/a2a/v1", "protocolBinding": "JSONRPC",
                                 "protocolVersion": "1.0"}],
        "capabilities": {"streaming": True},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "securityRequirements": [{"schemes": {"bearer": {"list": []}}}],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "add", "name": "Add note", "description": "Adds a note.", "tags": ["notes"]}],
    }
    card.update(fields)
    return {k: v for k, v in card.items() if v is not None}


def _v03_card(**fields: object) -> dict:
    card: dict = {
        "name": "Notes agent",
        "description": "Keeps notes.",
        "url": "https://notes.example/a2a",
        "preferredTransport": "JSONRPC",
        "protocolVersion": "0.3.0",
        "version": "1.0.0",
        "capabilities": {"streaming": True},
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "security": [{"bearer": []}],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "add", "name": "Add note", "description": "Adds a note.", "tags": ["notes"]}],
    }
    card.update(fields)
    return {k: v for k, v in card.items() if v is not None}


def _rule(tmp_path: Path, card: dict, rule_id: str) -> list:
    _write_agent_card(tmp_path, card)
    return [f for f in scan(tmp_path)[0] if f.rule_id == rule_id]


@pytest.mark.parametrize(("card", "era"), [
    ({"name": "a", "supportedInterfaces": []}, "1.0"),
    ({"name": "a", "securityRequirements": []}, "1.0"),
    ({"name": "a", "protocolVersion": "1.0"}, "1.0"),
    ({"name": "a", "protocolVersion": "1"}, "1.0"),
    ({"name": "a", "protocolVersion": "0.3.0"}, "pre-1.0"),
    ({"name": "a", "url": "https://x.example", "preferredTransport": "GRPC"}, "pre-1.0"),
    ({"name": "a", "url": "https://x.example", "securitySchemes": {}}, "pre-1.0"),
    ({"name": "a", "url": "https://x.example", "security": []}, "pre-1.0"),
    ({"name": "a", "signatures": []}, "pre-1.0"),
    ({"name": "a", "defaultInputModes": ["text/plain"]}, "pre-1.0"),
    ({"name": "a", "id": "a", "authentication": {"type": "bearer"}, "skills": []}, "legacy"),
    ({"name": "a"}, "legacy"),
])
def test_card_era(card: dict, era: str) -> None:
    from agent_audit_kit.scanners.a2a_protocol import _card_era

    assert _card_era(card) == era


@pytest.mark.parametrize("make", [_v1_card, _v03_card])
def test_a2a_002_a_declared_and_required_scheme_is_authentication(tmp_path: Path, make) -> None:
    assert not _rule(tmp_path, make(), "AAK-A2A-002")


@pytest.mark.parametrize(("fields", "evidence"), [
    ({"securitySchemes": None, "securityRequirements": None}, "has no authentication field"),
    ({"securitySchemes": {}}, "declares no security scheme"),
    ({"securitySchemes": None}, "declares no security scheme"),
    ({"securityRequirements": None}, "no security requirement"),
    ({"securityRequirements": []}, "no security requirement"),
    ({"securityRequirements": [{"schemes": {}}]}, "names no scheme"),
    ({"securityRequirements": [{"schemes": {"bearer": {"list": []}}}, {}]}, "names no scheme"),
])
def test_a2a_002_a_spec_card_that_requires_no_scheme_is_reported(
    tmp_path: Path, fields: dict, evidence: str,
) -> None:
    found = _rule(tmp_path, _v1_card(**fields), "AAK-A2A-002")
    assert len(found) == 1 and evidence in found[0].evidence, [f.evidence for f in found]
    assert found[0].line_number


def test_a2a_002_an_empty_0_3_requirement_admits_anyone(tmp_path: Path) -> None:
    """OpenAPI's `{}` among the requirements makes authentication optional."""
    found = _rule(tmp_path, _v03_card(security=[{"bearer": []}, {}]), "AAK-A2A-002")
    assert len(found) == 1 and "names no scheme" in found[0].evidence
    raw = (tmp_path / "agent-card.json").read_text().splitlines()
    assert '"security"' in raw[found[0].line_number - 1]


def test_a2a_002_both_requirement_names_are_read(tmp_path: Path) -> None:
    """The 1.0 sample still writes 0.3's `security`; a card may carry both."""
    card = _v1_card(securityRequirements=None, security=[{"bearer": []}])
    assert not _rule(tmp_path, card, "AAK-A2A-002")


def test_a2a_002_an_authentication_field_still_decides_first(tmp_path: Path) -> None:
    card = _v1_card(authentication={"type": "none"})
    found = _rule(tmp_path, card, "AAK-A2A-002")
    assert [f.evidence for f in found] == ["Authentication type is 'none'"]


@pytest.mark.parametrize("make", [_v1_card, _v03_card])
def test_a2a_003_and_007_do_not_ask_a_spec_card_for_fields_a2a_never_defined(
    tmp_path: Path, make,
) -> None:
    card = make()
    assert "id" not in card and all("inputSchema" not in s for s in card["skills"])
    _write_agent_card(tmp_path, card)
    assert not [f for f in scan(tmp_path)[0] if f.rule_id in ("AAK-A2A-003", "AAK-A2A-007")]


def test_a2a_003_and_007_still_judge_a_legacy_card(tmp_path: Path) -> None:
    card = {"name": "Legacy", "url": "https://legacy.example", "authentication": {"type": "bearer"},
            "skills": [{"name": "s"}]}
    _write_agent_card(tmp_path, card)
    found = {f.rule_id: f.evidence for f in scan(tmp_path)[0]}
    assert found["AAK-A2A-003"] == "Skill 's' has no inputSchema"
    assert found["AAK-A2A-007"] == "Agent Card has no 'id' or 'identity' field"


@pytest.mark.parametrize(("make", "list_key"), [
    (_v1_card, "supportedInterfaces"),
    (_v03_card, "additionalInterfaces"),
])
def test_a2a_007_reads_each_interface_url(tmp_path: Path, make, list_key: str) -> None:
    interfaces = [
        {"url": "https://notes.example/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
        {"url": "http://notes.example/a2a/grpc", "protocolBinding": "GRPC", "protocolVersion": "1.0"},
    ]
    found = _rule(tmp_path, make(**{list_key: interfaces}), "AAK-A2A-007")
    assert [f.evidence for f in found] == [
        f"Agent interface {list_key}[1] uses HTTP: http://notes.example/a2a/grpc",
    ]
    raw = (tmp_path / "agent-card.json").read_text().splitlines()
    assert "http://notes.example/a2a/grpc" in raw[found[0].line_number - 1]


def test_a2a_007_reports_an_http_url_once(tmp_path: Path) -> None:
    """0.3 cards repeat their `url` as the first additional interface."""
    url = "http://notes.example/a2a"
    card = _v03_card(url=url, additionalInterfaces=[
        {"url": url, "transport": "JSONRPC"},
        {"url": "http://notes.example/a2a/rest", "transport": "HTTP+JSON"},
        {"url": "http://notes.example/a2a/rest", "transport": "HTTP+JSON"},
    ])
    found = _rule(tmp_path, card, "AAK-A2A-007")
    assert [f.evidence for f in found] == [
        f"Agent uses HTTP endpoint 'url': {url}",
        "Agent interface additionalInterfaces[1] uses HTTP: http://notes.example/a2a/rest",
    ]


def test_a2a_007_skips_interface_entries_it_cannot_read(tmp_path: Path) -> None:
    card = _v1_card(supportedInterfaces=["http://x.example", {"url": 7}, {"protocolBinding": "GRPC"}, None])
    assert not _rule(tmp_path, card, "AAK-A2A-007")
