from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._crypto_assets import Algorithm, CryptoAsset, jose_alg
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    find_line_numbers,
    in_skip_dir,
    loads_json,
    make_finding,
    placed,
    RefusedJSON,
    read_text_capped,
    refuse,
    url_readings,
    relative_posix,
)

# ---- Known file names and patterns for A2A Agent Cards ----
_AGENT_CARD_FILES: list[str] = [
    "agent-card.json",
    ".well-known/agent.json",
]

# ---- AAK-A2A-001: Internal / privileged capability keywords ----
_INTERNAL_CAPABILITIES = re.compile(
    r"\b(admin|system|internal|debug|root)\b",
    re.IGNORECASE,
)

# ---- AAK-A2A-004: HTTP (not HTTPS) endpoint ----
_HTTP_URL_RE = re.compile(r"^http://", re.IGNORECASE)


def _is_http(value: str) -> bool:
    """True when a client would reach `value` over cleartext http.

    `^http://` alone missed what a WHATWG client (Node's `fetch`, a browser)
    still reads as http: a leading space, `http:/host`, `http:\\\\host`, a tab
    in the scheme. `url_readings` reads those; the regex still answers first.
    """
    return bool(_HTTP_URL_RE.match(value)) or any(
        reading.scheme == "http" for reading in url_readings(value)
    )


def _find_agent_cards(project_root: Path) -> list[Path]:
    """Discover A2A Agent Card files in the project."""
    found: list[Path] = []

    # Explicit known locations
    for rel in _AGENT_CARD_FILES:
        p = project_root / rel
        if p.is_file():
            found.append(p)

    # Glob for *agent-card*.json anywhere in the tree
    for p in project_root.rglob("*agent-card*.json"):
        if in_skip_dir(p, project_root):
            continue
        if p.is_file() and p not in found:
            found.append(p)

    return found


def _check_capabilities(
    data: dict[str, Any],
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """AAK-A2A-001: Check capabilities for internal / admin keywords; each finding
    comes with the key its line is found by (see `placed`)."""
    findings: list[tuple[Finding, str]] = []
    capabilities = data.get("capabilities", [])
    if isinstance(capabilities, list):
        for cap in capabilities:
            if isinstance(cap, str) and _INTERNAL_CAPABILITIES.search(cap):
                findings.append((make_finding(
                    "AAK-A2A-001",
                    rel_path,
                    f"Internal capability exposed: {cap}",
                ), cap))
    elif isinstance(capabilities, dict):
        for cap_name in capabilities:
            if isinstance(cap_name, str) and _INTERNAL_CAPABILITIES.search(cap_name):
                findings.append((make_finding(
                    "AAK-A2A-001",
                    rel_path,
                    f"Internal capability exposed: {cap_name}",
                ), cap_name))
    return findings


#: A card that is written to A2A 1.0: its interface list and the name 1.0
#: gives the security requirements.
_V1_FIELDS = ("supportedInterfaces", "securityRequirements")

#: Every other card field the A2A specification defines (0.1 to 0.3) that the
#: shape this module's first rules were written for does without.
_PRE_V1_FIELDS = (
    "securitySchemes", "security", "protocolVersion", "preferredTransport",
    "additionalInterfaces", "signatures", "supportsAuthenticatedExtendedCard",
    "defaultInputModes", "defaultOutputModes",
)

_V1_PROTOCOL_RE = re.compile(r"\s*v?[1-9][0-9]*(?:\.|\s*$)")

ERA_V1 = "1.0"
ERA_PRE_V1 = "pre-1.0"
ERA_LEGACY = "legacy"


def _card_era(data: dict[str, Any]) -> str:
    """Which shape a card is written in: `ERA_V1`, `ERA_PRE_V1` or `ERA_LEGACY`.

    `ERA_V1`: `supportedInterfaces` or `securityRequirements`, or a top-level
    `protocolVersion` of 1 or above. `ERA_PRE_V1`: any other field the A2A
    specification defines on a card from 0.1 to 0.3 (`_PRE_V1_FIELDS`). A
    protocol version or a transport name alone cannot place a pre-1.0 card more
    finely: 0.2.0 had neither, 0.2.5 had both. `ERA_LEGACY`: none of them, which
    leaves the shape this module's first rules were written for, a card `id` or
    `identity`, an `authentication` object and a skill `inputSchema`.

    No A2A version, 0.1 to 1.0, defines a card `id` or `identity` or a skill
    `inputSchema`, so AAK-A2A-003 and the identity half of AAK-A2A-007 judge a
    legacy card only. They used to judge every card, and the specification's
    own sample card (section 8.5, kept verbatim under
    `tests/fixtures/a2a_spec_cards/`) fired both, along with AAK-A2A-002, whose
    check now reads the specification's security fields (`_security_gap`).
    """
    version = data.get("protocolVersion")
    if any(key in data for key in _V1_FIELDS) or (
        isinstance(version, str) and _V1_PROTOCOL_RE.match(version)
    ):
        return ERA_V1
    if any(key in data for key in _PRE_V1_FIELDS):
        return ERA_PRE_V1
    return ERA_LEGACY


def _requirement_schemes(entry: object) -> list[str]:
    """The scheme names one security requirement asks a caller to satisfy.

    A 0.2 or 0.3 requirement is OpenAPI's object of scheme name to scopes
    (`{"google": ["openid"]}`); 1.0's JSON wraps the same map in `schemes`
    (`{"schemes": {"google": {"list": ["openid"]}}}`). A bare string is read as
    the one scheme it names.
    """
    if isinstance(entry, str):
        return [entry] if entry.strip() else []
    if not isinstance(entry, dict):
        return []
    inner = entry.get("schemes")
    if len(entry) == 1 and isinstance(inner, dict):
        return [str(name) for name in inner]
    return [str(name) for name in entry]


def _security_gap(data: dict[str, Any]) -> tuple[str, str] | None:
    """Why a card with no `authentication` field requires no authentication,
    and the text its line is found by; None when it requires some.

    A2A 0.2 replaced 0.1's `authentication` with OpenAPI's pair: `securitySchemes`,
    the schemes by name, and a list of requirements, `security` before 1.0 and
    `securityRequirements` in 1.0 (whose own sample card in section 8.5 still
    writes `security`, so both are read). A caller satisfies any one requirement,
    and each requirement names the schemes it needs together, so a requirement
    that names none lets a caller in with no credentials, as it does in OpenAPI.
    Whether a requirement names a scheme the card declares, and whether the
    server enforces it, are not read.
    """
    present = [key for key in ("securityRequirements", "security") if key in data]
    if "securitySchemes" not in data and not present:
        return "Agent Card has no authentication field", "capabilities"
    schemes = data.get("securitySchemes")
    if not isinstance(schemes, dict) or not schemes:
        return "Agent Card declares no security scheme: securitySchemes is missing or empty", "securitySchemes"
    where = f'"{present[0]}"' if present else '"securitySchemes"'
    requirements: list[object] = []
    for key in present:
        value = data.get(key)
        if isinstance(value, list):
            requirements.extend(value)
    if not requirements:
        return ("Agent Card declares security schemes but no security requirement, "
                "so it requires none of them"), where
    if any(not _requirement_schemes(entry) for entry in requirements):
        return ("Agent Card lists a security requirement that names no scheme, "
                "which lets a caller in with no credentials"), where
    return None


def _check_authentication(
    data: dict[str, Any],
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """AAK-A2A-002: Check for missing or none-type authentication.

    With no `authentication` (or `auth`) field, a card that declares a scheme
    and requires it through the specification's security fields has declared
    authentication (`_security_gap`).
    """
    findings: list[Finding] = []
    auth = data.get("authentication", data.get("auth"))

    if auth is None:
        gap = _security_gap(data)
        if gap is not None:
            evidence, key = gap
            findings.append(make_finding(
                "AAK-A2A-002",
                rel_path,
                evidence,
                find_line_number(raw_text, key) or 1,
            ))
    elif isinstance(auth, dict):
        auth_type = auth.get("type", "")
        if isinstance(auth_type, str) and auth_type.lower() == "none":
            findings.append(make_finding(
                "AAK-A2A-002",
                rel_path,
                "Authentication type is 'none'",
                find_line_number(raw_text, "none"),
            ))
    elif isinstance(auth, str) and auth.lower() == "none":
        findings.append(make_finding(
            "AAK-A2A-002",
            rel_path,
            "Authentication is 'none'",
            find_line_number(raw_text, auth),
        ))

    return findings


def _check_skills(
    data: dict[str, Any],
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """AAK-A2A-003: Check for missing inputSchema in skill definitions; each finding
    comes with the key its line is found by (see `placed`).

    A legacy card only (`_card_era`): no A2A version defines a skill
    `inputSchema`, a skill there names media types in `inputModes`, so a card
    written to the specification has no field for this rule to ask for.
    """
    findings: list[tuple[Finding, str]] = []
    if _card_era(data) != ERA_LEGACY:
        return findings
    skills = data.get("skills", [])
    if not isinstance(skills, list):
        return findings

    for skill in skills:
        if not isinstance(skill, dict):
            continue
        skill_name = skill.get("name", skill.get("id", "<unnamed>"))
        input_schema = skill.get("inputSchema")
        if input_schema is None:
            findings.append((make_finding(
                "AAK-A2A-003",
                rel_path,
                f"Skill '{skill_name}' has no inputSchema",
            ), str(skill_name)))
        elif isinstance(input_schema, dict) and not input_schema:
            findings.append((make_finding(
                "AAK-A2A-003",
                rel_path,
                f"Skill '{skill_name}' has empty inputSchema",
            ), str(skill_name)))

    return findings


def _check_endpoints(
    data: dict[str, Any],
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """AAK-A2A-004: Check url/endpoint fields for HTTP (not HTTPS); each finding
    comes with the key its line is found by (see `placed`)."""
    findings: list[tuple[Finding, str]] = []

    # Check top-level url/endpoint fields
    for key in ("url", "endpoint", "baseUrl", "base_url"):
        val = data.get(key, "")
        if isinstance(val, str) and _is_http(val):
            findings.append((make_finding(
                "AAK-A2A-004",
                rel_path,
                f"Field '{key}' uses HTTP: {val}",
            ), val))

    # Check nested skills for endpoints
    skills = data.get("skills", [])
    if isinstance(skills, list):
        for skill in skills:
            if not isinstance(skill, dict):
                continue
            skill_name = skill.get("name", skill.get("id", "<unnamed>"))
            for key in ("url", "endpoint"):
                val = skill.get(key, "")
                if isinstance(val, str) and _is_http(val):
                    findings.append((make_finding(
                        "AAK-A2A-004",
                        rel_path,
                        f"Skill '{skill_name}' {key} uses HTTP: {val}",
                    ), val))

    return findings


_LIFETIME_KEYS: list[str] = [
    "tokenLifetime", "token_lifetime", "expiresIn", "expires_in",
]

_DURATION_RE = re.compile(r"^(\d+)\s*h$", re.IGNORECASE)


def _parse_lifetime_seconds(value: Any) -> int | None:
    """Attempt to interpret a lifetime value as seconds.

    Handles:
      - int / float (treated as seconds)
      - str digits (treated as seconds)
      - str like "2h" (treated as hours -> seconds)
    """
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        value_stripped = value.strip()
        if value_stripped.isdigit():
            return int(value_stripped)
        m = _DURATION_RE.match(value_stripped)
        if m:
            return int(m.group(1)) * 3600
    return None


def _objects_depth_first(data: object) -> Iterator[dict[str, Any]]:
    """`data` and every object under it, in the order the JWT checks met them
    when they recursed: an object, then each object value, or each object
    directly inside a list value, with everything under it, before the next.
    A list inside a list is not entered, as it never was.

    One frame per level took an agent card nested past the recursion limit,
    which JSON's parser reads on Python 3.12 and later (about 10,000 levels),
    down with the whole scanner and its findings on every other card. The
    walk keeps its own stack.
    """
    stack: list[object] = [data]
    while stack:
        obj = stack.pop()
        if not isinstance(obj, dict):
            continue
        yield obj
        children: list[object] = []
        for value in obj.values():
            if isinstance(value, dict):
                children.append(value)
            elif isinstance(value, list):
                children.extend(value)
        stack.extend(reversed(children))


def _check_jwt_lifetime(
    data: dict[str, Any],
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """AAK-A2A-005: Check for JWT token lifetime > 1 hour."""
    findings: list[Finding] = []
    for obj in _objects_depth_first(data):
        for key in _LIFETIME_KEYS:
            if key in obj:
                seconds = _parse_lifetime_seconds(obj[key])
                if seconds is not None and seconds > 3600:
                    findings.append(make_finding(
                        "AAK-A2A-005",
                        rel_path,
                        f"JWT lifetime '{key}' is {seconds}s (>{3600}s)",
                        find_line_number(raw_text, key),
                    ))
    return findings


def _check_jwt_validation(
    data: dict[str, Any],
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """AAK-A2A-006: Check for weak JWT validation settings."""
    findings: list[Finding] = []
    for obj in _objects_depth_first(data):
        # Check verifySignature / verify_signature == false
        for key in ("verifySignature", "verify_signature"):
            val = obj.get(key)
            if val is False or (isinstance(val, str) and val.lower() == "false"):
                findings.append(make_finding(
                    "AAK-A2A-006",
                    rel_path,
                    f"'{key}' is disabled",
                    find_line_number(raw_text, key),
                ))
        # Check algorithms list for "none"
        algorithms = obj.get("algorithms", [])
        if isinstance(algorithms, list):
            for alg in algorithms:
                if isinstance(alg, str) and alg.lower() == "none":
                    findings.append(make_finding(
                        "AAK-A2A-006",
                        rel_path,
                        "JWT algorithms include 'none'",
                        find_line_number(raw_text, alg),
                    ))
    return findings


def _check_impersonation(
    data: dict[str, Any],
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """AAK-A2A-007: Check for agent impersonation risk.

    Flags when:
    - a legacy card (`_card_era`) has neither 'id' nor 'identity' field, OR
    - Any top-level URL/endpoint field uses HTTP.

    The interface URLs are `_check_interface_urls`. No A2A version defines a
    card `id` or `identity`, so a card written to the specification is not
    asked for one.
    """
    findings: list[Finding] = []

    has_id = "id" in data or "identity" in data
    if not has_id and _card_era(data) == ERA_LEGACY:
        findings.append(make_finding(
            "AAK-A2A-007",
            rel_path,
            "Agent Card has no 'id' or 'identity' field",
            1,
        ))

    for key in ("url", "endpoint", "baseUrl", "base_url"):
        val = data.get(key, "")
        if isinstance(val, str) and _is_http(val):
            findings.append(make_finding(
                "AAK-A2A-007",
                rel_path,
                f"Agent uses HTTP endpoint '{key}': {val}",
                find_line_number(raw_text, val),
            ))

    return findings


#: Where a card lists the addresses it serves A2A on: 1.0's interface list
#: and the extra interfaces 0.3 lists beside its top-level `url`.
_INTERFACE_LISTS = ("supportedInterfaces", "additionalInterfaces")


def _check_interface_urls(
    data: dict[str, Any],
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """AAK-A2A-007's HTTP condition on each interface's `url`; each finding comes
    with the key its line is found by (see `placed`).

    A 1.0 card names its addresses only here, so without this the rule read
    none of them. A URL already reported from a top-level field, or from an
    earlier interface, is not reported again: a 0.3 card commonly repeats its
    `url` as the first of its `additionalInterfaces`.
    """
    findings: list[tuple[Finding, str]] = []
    # The top-level fields `_check_impersonation` already judged: one of them is
    # http exactly when the same string here is.
    seen: set[str] = set()
    for key in ("url", "endpoint", "baseUrl", "base_url"):
        value = data.get(key)
        if isinstance(value, str):
            seen.add(value)
    for list_key in _INTERFACE_LISTS:
        interfaces = data.get(list_key)
        if not isinstance(interfaces, list):
            continue
        for i, interface in enumerate(interfaces):
            if not isinstance(interface, dict):
                continue
            url = interface.get("url")
            if not isinstance(url, str) or url in seen or not _is_http(url):
                continue
            seen.add(url)
            findings.append((make_finding(
                "AAK-A2A-007",
                rel_path,
                f"Agent interface {list_key}[{i}] uses HTTP: {url}",
            ), url))
    return findings


# ---------------------------------------------------------------------------
# A2A 1.0: card signatures and the extended card (AAK-A2A-013, -014, -018)
# ---------------------------------------------------------------------------


def _is_signature(entry: object) -> bool:
    """An AgentCardSignature with both members A2A section 8.4.2 requires,
    `protected` and `signature`, each a non-empty string. Nothing is verified."""
    if not isinstance(entry, dict):
        return False
    protected, signature = entry.get("protected"), entry.get("signature")
    return (
        isinstance(protected, str) and bool(protected.strip())
        and isinstance(signature, str) and bool(signature.strip())
    )


def _check_signed(data: dict[str, Any], rel_path: str, raw_text: str) -> list[Finding]:
    """AAK-A2A-013: a card written to the specification that carries no signature.

    A legacy card (`_card_era`) is left to AAK-A2A-007, which asks it for an
    `id`: it is not written to any version of the specification, so there is no
    signature format to ask it for. A pre-1.0 card is asked like a 1.0 one:
    `_card_era` cannot tell 0.2 from 0.3, and either way a client has nothing
    to verify.
    """
    if _card_era(data) == ERA_LEGACY:
        return []
    signatures = data.get("signatures")
    if isinstance(signatures, list) and any(_is_signature(entry) for entry in signatures):
        return []
    if "signatures" not in data:
        return [make_finding("AAK-A2A-013", rel_path, "Agent Card has no `signatures`", 1)]
    return [make_finding(
        "AAK-A2A-013",
        rel_path,
        "Agent Card's `signatures` holds no entry with both a `protected` header and a `signature`",
        find_line_number(raw_text, '"signatures"') or 1,
    )]


#: The JWS header parameters that tell a verifier where to fetch the key: a
#: JWK Set URL and an X.509 certificate chain URL. RFC 7515 sections 4.1.2 and
#: 4.1.5 require TLS for both; A2A section 8.4.2 names `jku`.
_KEY_URL_PARAMS = ("jku", "x5u")


def _is_https(value: str) -> bool:
    """True when every client reads `value` as an https URL (`url_readings`)."""
    readings = url_readings(value)
    return bool(readings) and all(reading.scheme == "https" for reading in readings)


def _check_key_urls(
    data: dict[str, Any],
    card_path: Path,
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """AAK-A2A-014: a key URL in a signature's headers that is not https; each
    finding comes with the key its line is found by (see `placed`).

    The protected header is decoded once per signature, through the same reader
    and under the same cap as AAK-PQC-JOSE-001's (`_signature_protected`); the
    unprotected `header` is plain JSON already.
    """
    findings: list[tuple[Finding, str]] = []
    signatures = data.get("signatures")
    if not isinstance(signatures, list):
        return findings
    for i, signature in enumerate(signatures):
        if not isinstance(signature, dict):
            continue
        protected, _refused = _signature_protected(signature, card_path)
        unprotected = signature.get("header")
        for place, header in (("protected", protected), ("unprotected", unprotected)):
            if not isinstance(header, dict):
                continue
            for param in _KEY_URL_PARAMS:
                value = header.get(param)
                if not isinstance(value, str) or _is_https(value):
                    continue
                key = signature["protected"] if place == "protected" else json.dumps(value)
                findings.append((make_finding(
                    "AAK-A2A-014",
                    rel_path,
                    f"signatures[{i}] {place} header gives `{param}` as {value[:200]!r}, not an https URL",
                ), key))
    return findings


#: The fields that declare an extended Agent Card before A2A 1.0, at the top
#: level: `supportsAuthenticatedExtendedCard` (0.2.5 and 0.3.0 types) and
#: `supportsExtendedAgentCard` (the legacy name Appendix A.2.2 of 1.0.1 gives).
_LEGACY_EXTENDED_CARD_FLAGS = ("supportsAuthenticatedExtendedCard", "supportsExtendedAgentCard")


def _extended_card_flag(data: dict[str, Any]) -> str | None:
    """The field by which a card declares an extended card, or None."""
    capabilities = data.get("capabilities")
    if isinstance(capabilities, dict) and capabilities.get("extendedAgentCard") is True:
        return "extendedAgentCard"
    for flag in _LEGACY_EXTENDED_CARD_FLAGS:
        if data.get(flag) is True:
            return flag
    return None


def _check_extended_card(data: dict[str, Any], rel_path: str, raw_text: str) -> list[Finding]:
    """AAK-A2A-018: an extended card on offer and no scheme to require for it.

    A2A 1.0 sections 3.1.11 and 13.3: the extended card MUST require one of the
    schemes the public card declares in `securitySchemes`. The extended card
    arrived in 0.2, which declares schemes there, so 0.1's `authentication`
    object is not read for one.
    """
    flag = _extended_card_flag(data)
    if flag is None:
        return []
    schemes = data.get("securitySchemes")
    if isinstance(schemes, dict) and schemes:
        return []
    shown = "capabilities.extendedAgentCard" if flag == "extendedAgentCard" else flag
    return [make_finding(
        "AAK-A2A-018",
        rel_path,
        f"Agent Card sets {shown} but declares no security scheme in securitySchemes",
        find_line_number(raw_text, f'"{flag}"') or 1,
    )]


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan A2A Agent Card files for protocol security issues.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for card_path, rel_path, raw_text, data in _cards(project_root):
        scanned_files.add(rel_path)

        # The checks that report one finding per capability or skill find their
        # lines in one pass over the card each, not one search of it per finding.
        findings.extend(placed(raw_text, _check_capabilities(data, rel_path)))
        findings.extend(_check_authentication(data, rel_path, raw_text))
        findings.extend(placed(raw_text, _check_skills(data, rel_path)))
        findings.extend(placed(raw_text, _check_endpoints(data, rel_path)))
        findings.extend(_check_jwt_lifetime(data, rel_path, raw_text))
        findings.extend(_check_jwt_validation(data, rel_path, raw_text))
        findings.extend(_check_impersonation(data, rel_path, raw_text))
        findings.extend(placed(raw_text, _check_interface_urls(data, rel_path)))
        findings.extend(_check_signed(data, rel_path, raw_text))
        findings.extend(placed(raw_text, _check_key_urls(data, card_path, rel_path)))
        findings.extend(_check_extended_card(data, rel_path, raw_text))
        findings.extend(_check_2026_gaps(data, rel_path, raw_text))
        findings.extend(_check_pq_jose(data, card_path, rel_path, raw_text))

    return findings, scanned_files


def _cards(project_root: Path) -> Iterator[tuple[Path, str, str, dict[str, Any]]]:
    """Each Agent Card that parses to an object: its path, its path relative
    to the root, its text and its data. What `scan` and `crypto_assets` read."""
    for card_path in _find_agent_cards(project_root):
        try:
            raw_text = read_text_capped(card_path, CONFIG_MAX_BYTES, errors="replace")
            if len(raw_text) > 1_000_000:
                continue
            data = loads_json(raw_text, card_path)
        except (json.JSONDecodeError, OSError):
            continue

        if not isinstance(data, dict):
            continue

        rel_path = (
            relative_posix(card_path, project_root)
            if card_path.is_relative_to(project_root)
            else str(card_path)
        )
        yield card_path, rel_path, raw_text, data


# ---------------------------------------------------------------------------
# 2026 gaps — AAK-A2A-008..012
# ---------------------------------------------------------------------------


def _check_2026_gaps(
    data: dict[str, Any],
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """Fire AAK-A2A-008..012 (mutual auth, delegation, transitive, replay, schema)."""
    findings: list[Finding] = []

    auth_section = data.get("authentication") or {}
    if isinstance(auth_section, dict):
        scheme = str(auth_section.get("scheme", "")).lower()
        mutual = bool(
            auth_section.get("mutual") or auth_section.get("mutual_tls")
            or "mtls" in scheme or "mutual" in scheme
        )
        if not mutual and ("bearer" in scheme or "oauth" in scheme):
            findings.append(
                make_finding(
                    "AAK-A2A-008",
                    rel_path,
                    f"Auth scheme {scheme!r} does not declare mutual authentication",
                    line_number=find_line_number(raw_text, "authentication"),
                )
            )

    delegation = data.get("delegation")
    if isinstance(delegation, dict) and delegation:
        max_hops = delegation.get("max_depth") or delegation.get("max_hops")
        if max_hops is None:
            findings.append(
                make_finding(
                    "AAK-A2A-009",
                    rel_path,
                    "Delegation block present but max_depth/max_hops is not set",
                    line_number=find_line_number(raw_text, "delegation"),
                )
            )

    trust = data.get("trust") or {}
    if isinstance(trust, dict) and trust.get("accepts_relayed_claims") is True:
        findings.append(
            make_finding(
                "AAK-A2A-010",
                rel_path,
                "Agent Card advertises accepts_relayed_claims=true (transitive trust)",
                line_number=find_line_number(raw_text, "accepts_relayed_claims"),
            )
        )

    tokens = data.get("tokens")
    if isinstance(tokens, dict) and tokens:
        has_antireplay = any(k in tokens for k in ("jti", "nonce", "require_jti", "replay_window"))
        if not has_antireplay:
            findings.append(
                make_finding(
                    "AAK-A2A-011",
                    rel_path,
                    "Agent Card token config has no jti/nonce/replay_window",
                    line_number=find_line_number(raw_text, "tokens"),
                )
            )

    # Only demand schema_version on Agent Cards that actually look 2026-era
    # (i.e. have the newer tokens/delegation sections). Legacy skill-only
    # cards from 2024/2025 should not be flagged.
    has_new_sections = any(k in data for k in ("tokens", "delegation", "trust"))
    if has_new_sections and "schema_version" not in data and "a2a_version" not in data and "apiVersion" not in data:
        findings.append(
            make_finding(
                "AAK-A2A-012",
                rel_path,
                "Agent Card has no schema_version/a2a_version discriminator",
                line_number=1,
            )
        )

    return findings


# ---------------------------------------------------------------------------
# AAK-PQC-JOSE-001: the JOSE algorithms an Agent Card signs with or allows
# ---------------------------------------------------------------------------

#: A `signatures[].protected` header longer than this is not decoded, and the
#: card is reported as not read. A2A's example header is 118 characters; the
#: cap leaves room for an `x5c` chain of post-quantum certificates.
MAX_PROTECTED_CHARS = 65_536
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]*")

#: What a card that also carries a classical algorithm gets from ML-DSA.
DUAL_SIGNED_NOTE = (
    "A2A section 8.4.3 asks a client to verify at least one signature, so a client "
    "that accepts any one still accepts this card with its ML-DSA signature removed; "
    "ML-DSA protects the card only where the verifier requires it."
)


class _JoseName(NamedTuple):
    """One algorithm the card names.

    Attributes:
        name: The `alg` as written, trimmed.
        where: `signatures[<i>]` or `algorithms`.
        key: The text its line is found by.
        algorithm: The registered JOSE algorithm, or None for a name the
            registry does not list.
    """

    name: str
    where: str
    key: str
    algorithm: Algorithm | None


def _protected_header(protected: str, card_path: Path) -> tuple[dict[str, Any] | None, bool]:
    """The JWS Protected Header a base64url `protected` value encodes, or None,
    and whether the JSON parser refused it (nested past its limit).

    RFC 7515 writes it unpadded; trailing `=` is tolerated. A value that is not
    base64url, not UTF-8 or not a JSON object is no header.
    """
    text = protected.strip().rstrip("=")
    if not _BASE64URL_RE.fullmatch(text):
        return None, False
    try:
        decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
        header = loads_json(decoded, card_path)
    except RefusedJSON:
        return None, True
    except (binascii.Error, ValueError):
        return None, False
    return (header if isinstance(header, dict) else None), False


def _signature_protected(signature: dict[str, Any], card_path: Path) -> tuple[dict[str, Any] | None, bool]:
    """The decoded protected header of one AgentCardSignature, or None, and
    whether it was refused: a `protected` value longer than
    `MAX_PROTECTED_CHARS` is not decoded, and the card is reported as not read."""
    protected = signature.get("protected")
    if not isinstance(protected, str):
        return None, False
    if len(protected) > MAX_PROTECTED_CHARS:
        refuse(card_path, f"a signatures[].protected header longer than {MAX_PROTECTED_CHARS:,} characters")
        return None, True
    return _protected_header(protected, card_path)


def _signature_alg(signature: dict[str, Any], card_path: Path) -> tuple[str | None, bool]:
    """The `alg` of one AgentCardSignature, and whether its header was refused.

    A2A section 8.4.2 puts `alg` in the base64url `protected` header; RFC 7515
    allows it in the unprotected `header` instead (the two must not share a
    name), so that is read when the protected header names none. An `alg` of
    `none` signs nothing and is left out.
    """
    alg: object = None
    header, refused = _signature_protected(signature, card_path)
    if refused:
        return None, True
    if header is not None:
        alg = header.get("alg")
    if not isinstance(alg, str):
        unprotected = signature.get("header")
        if isinstance(unprotected, dict):
            alg = unprotected.get("alg")
    if not isinstance(alg, str) or not alg.strip() or alg.strip().lower() == "none":
        return None, False
    return alg.strip(), False


def _jose_names(data: dict[str, Any], card_path: Path) -> tuple[list[_JoseName], bool]:
    """Every JOSE algorithm the card names, signatures first, then every
    `algorithms` list in the card (`none` left to AAK-A2A-006), and whether a
    signature's header was refused, which leaves the card undecided."""
    names: list[_JoseName] = []
    refused = False
    signatures = data.get("signatures")
    if isinstance(signatures, list):
        for i, signature in enumerate(signatures):
            if not isinstance(signature, dict):
                continue
            alg, was_refused = _signature_alg(signature, card_path)
            refused = refused or was_refused
            if alg is None:
                continue
            protected = signature.get("protected")
            key = protected if isinstance(protected, str) and protected else json.dumps(alg)
            names.append(_JoseName(alg, f"signatures[{i}]", key, jose_alg(alg)))
    for obj in _objects_depth_first(data):
        algorithms = obj.get("algorithms")
        if not isinstance(algorithms, list):
            continue
        for alg in algorithms:
            if isinstance(alg, str) and alg.strip() and alg.strip().lower() != "none":
                names.append(_JoseName(alg.strip(), "algorithms", json.dumps(alg), jose_alg(alg)))
    return names, refused


def _described(algorithm: Algorithm) -> str:
    """`ECDSA on P-256`, `EdDSA on Ed25519`, `RSASSA-PKCS1`: the family, and the
    curve where the `alg` fixes one."""
    if algorithm.curve:
        return f"{algorithm.family} on {algorithm.curve.split('/', 1)[1]}"
    if algorithm.family in ("ECDSA", "EdDSA", "ECDH"):
        return f"{algorithm.family}, curve set by the key"
    return algorithm.family


def _classical_only(names: list[_JoseName]) -> list[_JoseName]:
    """The quantum-vulnerable names, when every public-key algorithm the card
    names is one; otherwise nothing. A name the JOSE registry does not list
    leaves the card undecided, and an HMAC `alg` is symmetric, so neither."""
    classical: list[_JoseName] = []
    for name in names:
        algorithm = name.algorithm
        if algorithm is None or (algorithm.nist_quantum_level or 0) > 0:
            return []
        if algorithm.quantum_vulnerable:
            classical.append(name)
    return classical


def _check_pq_jose(
    data: dict[str, Any],
    card_path: Path,
    rel_path: str,
    raw_text: str,
) -> list[Finding]:
    """AAK-PQC-JOSE-001: one finding per card whose every public-key JOSE
    algorithm is quantum-vulnerable, naming each one once with its curve."""
    names, refused = _jose_names(data, card_path)
    classical = [] if refused else _classical_only(names)
    if not classical:
        return []
    shown: dict[str, str] = {}
    for name in classical:
        if name.name not in shown and name.algorithm is not None:
            shown[name.name] = f"{name.name} ({_described(name.algorithm)}) in {name.where}"
    return [make_finding(
        "AAK-PQC-JOSE-001",
        rel_path,
        "Agent Card names only quantum-vulnerable JOSE algorithms: " + "; ".join(shown.values()),
        find_line_number(raw_text, classical[0].key),
    )]


def crypto_assets(project_root: Path) -> list[CryptoAsset]:
    """The JOSE algorithms each Agent Card signs with or allows, as CBOM assets.

    Read by the same walk `scan` uses. Each carries `cryptoFunction` (`sign` for
    a signature's `alg`, `verify` for an `algorithms` entry, the list a verifier
    accepts) and `symbol` (`signatures[<i>]` or `algorithms`). A name the JOSE
    registry does not list is left out. An ML-DSA entry on a card that also
    names a quantum-vulnerable algorithm carries `DUAL_SIGNED_NOTE`.
    """
    assets: dict[tuple[str, int, str, str], CryptoAsset] = {}
    for card_path, rel_path, raw_text, data in _cards(project_root):
        known = [n for n in _jose_names(data, card_path)[0] if n.algorithm is not None]
        mixed = any(n.algorithm.quantum_vulnerable for n in known if n.algorithm) and any(
            (n.algorithm.nist_quantum_level or 0) > 0 for n in known if n.algorithm
        )
        lines = find_line_numbers(raw_text, [n.key for n in known])
        for n in known:
            function = "sign" if n.where.startswith("signatures[") else "verify"
            properties = [("cryptoFunction", function), ("symbol", n.where)]
            if mixed and n.algorithm is not None and (n.algorithm.nist_quantum_level or 0) > 0:
                properties.append(("aak:note", DUAL_SIGNED_NOTE))
            line = lines[n.key]
            assets.setdefault((rel_path, line or 0, n.name, n.where), CryptoAsset(
                asset_type="algorithm",
                name=n.name,
                path=Path(rel_path).as_posix(),
                line=line,
                source="a2a_protocol",
                algorithm=n.algorithm,
                properties=tuple(sorted(properties)),
            ))
    return [assets[k] for k in sorted(assets)]
