"""OAuth 2.1 misconfiguration scanner.

Fires AAK-OAUTH-001..010. MCP spec 2025-11-25 makes OAuth 2.1 mandatory with
PKCE+S256, RFC 8707 Resource Indicators, and RFC 9728 Protected Resource
Metadata; this scanner pattern-matches violations in source code and config
files. AAK-OAUTH-006 to -010 are the issuer and discovery checks the 2026-07-28
revision's profile runs (`--profile mcp-2026-07-28`): 009 and 010 read how a
client checks the issuer (SEP-2468), where 006 reads only whether it does.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import find_line_number, make_finding, in_skip_dir, read_text_refusing, relative_posix


_SCAN_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".json", ".yaml", ".yml", ".toml"}
_MAX_FILE_BYTES = 512_000

_OAUTH_HINT = re.compile(
    r"\b(?:oauth|authorization_endpoint|token_endpoint|client_id|authorize\()",
    re.IGNORECASE,
)

_PKCE_PRESENT_RE = re.compile(
    r"\b(?:code_verifier|pkce)\b|"
    r"code_challenge(?!_method)",  # plain 'code_challenge' but not 'code_challenge_method'
    re.IGNORECASE,
)
_PKCE_PLAIN_RE = re.compile(
    r"code_challenge_method['\"]?\s*[:=]\s*['\"]?plain\b",
    re.IGNORECASE,
)
_WILDCARD_REDIRECT_RE = re.compile(
    r"""redirect_uri(?:s)?['\"]?\s*[:=]\s*['\"]?\[\s*['\"]\*['\"]|"""
    r"""redirect_uri(?:s)?['\"]?\s*[:=]\s*['\"]?(?:\*|https?://\*|http://localhost[:/]?)|"""
    r"""redirect_uri(?:s)?\s*:\s*\[\s*['\"]\*['\"]""",
    re.IGNORECASE,
)
_TOKEN_FORWARD_RE = re.compile(
    r"""(?:["']Authorization["']\s*:\s*(?:request|req|event|input)\.headers\s*\[|"""
    r"""(?:headers|request\.headers)\s*\[\s*['\"]Authorization['\"]\s*\]\s*=\s*(?:request\.|req\.|event\.|input\.))""",
    re.IGNORECASE,
)
_BEARER_ONLY_RE = re.compile(
    r"Bearer\s+['\"]?(?:[a-zA-Z0-9_\-\.]+)['\"]?",
)
_DPOP_HINT_RE = re.compile(r"\b(?:DPoP|dpop)\b|cnf\b", re.IGNORECASE)

# RFC 9207 (MCP 2026-07-28, SEP-2468): the client must validate the `iss`
# authorization-response parameter. Fire when the file handles an authorization
# response (token exchange with grant_type=authorization_code, or a callback
# that reads `code` and `state`) but never references `iss`.
_AUTHCODE_FLOW_RE = re.compile(
    r"grant_type['\"]?\s*[:=]\s*['\"]?authorization_code"
    r"|\bexchange[_A-Za-z]*code[_A-Za-z]*token\b"
    r"|\bexchangeCodeForToken\b"
    r"|(?:args|query|params|query_params|searchParams|GET)\s*(?:\.get\s*\(|\[)\s*"
    r"['\"]code['\"]",
    re.IGNORECASE,
)
_ISS_PRESENT_RE = re.compile(r"\biss\b")

# AAK-OAUTH-009 (SEP-2468, RFC 8414 Section 3.3): the `issuer` in authorization
# server metadata MUST be identical to the issuer the well-known URL was built
# from, and a client MUST NOT use metadata that differs. Two shapes skip it: the
# TypeScript SDK's opt-outs set to `true` (`skipIssuerMetadataValidation` on the
# transport and `auth()`, `skipIssuerValidation` on
# `discoverAuthorizationServerMetadata`, both documented there as
# security-weakening), and discovery written by hand that fetches the metadata
# document and reads an endpoint out of it in a file that never reads `issuer`.
# Only code files: a data file holding the option is not a client using it.
_CODE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs"})
_SKIP_ISSUER_RE = re.compile(r"""\bskipIssuer(?:Metadata)?Validation["']?\s*:\s*true\b""")
_AS_METADATA_PATH_RE = re.compile(r"\.well-known/(?:oauth-authorization-server|openid-configuration)\b")
# An endpoint read out of the parsed document: a subscript, `.get(...)` or an
# attribute, never one being assigned (`metadata["token_endpoint"] = ...` is a
# server writing its own metadata).
_ENDPOINT_READ_RE = re.compile(
    r"""\[\s*["'](?:token_endpoint|authorization_endpoint)["']\s*\](?!\s*=(?!=))"""
    r"""|\.get\(\s*["'](?:token_endpoint|authorization_endpoint)["']"""
    r"""|\.(?:token_endpoint|authorization_endpoint)\b(?!\s*=(?!=))"""
)
# The document's `issuer` read anywhere in the file: a quoted key (a subscript,
# `.get(...)`, or a key the file writes), an attribute, or a destructured name.
# Whether anything is compared with it is not read.
_ISSUER_READ_RE = re.compile(r"""["']issuer["']|\.issuer\b|\{\s*(?:[\w$]+\s*,\s*)*issuer\b""")

# AAK-OAUTH-010 (SEP-2468, RFC 9207 Section 2.4): a present `iss` is compared with
# the recorded issuer by simple string comparison, with no case folding,
# default-port elision, trailing-slash or percent-encoding normalization; and when
# the server's metadata sets `authorization_response_iss_parameter_supported` to
# true, a response with no `iss` is rejected. A name for the parameter: `iss`, or
# one ending `_iss` or `Iss` (`returned_iss`, `callbackIss`), never `miss`.
_ISS_NAME = r"(?:[A-Za-z0-9]+_)?iss|[a-z][A-Za-z0-9]*Iss"
_ISS_NAME_RE = re.compile(rf"\b(?:{_ISS_NAME})\b")
_COMPARISON_RE = re.compile(r"[!=]==?")
_NORMALISER_RE = re.compile(
    r"\.(?:rstrip|lstrip|strip|lower|upper|casefold|toLowerCase|toUpperCase|toLocaleLowerCase"
    r"|trimEnd|trimStart|trim|normalize)\s*\("
    r"|\b(?:urlparse|urlsplit|urljoin|urlunparse|urlunsplit|normalize_url|normalizeUrl)\s*\("
    r"|\bnew\s+URL\s*\("
)
# `if iss and iss != expected` and its TS/JS forms: the comparison runs only
# when `iss` is there, so a response without one goes through.
_ISS_IF_PRESENT_RE = re.compile(
    rf"\b({_ISS_NAME})\b(?:\s+is\s+not\s+None|\s*!==?\s*(?:None|null|undefined))?"
    r"\s*(?:\band\b|&&)\s*\1\b\s*(?:!==?|===?)"
)
_ISS_SUPPORTED_RE = re.compile(
    r"authorization_response_iss_parameter_supported|authorizationResponseIssParameterSupported"
)

# RFC 8707 Resource Indicators (ratified MCP 2025-11-25 auth spec): the client
# MUST send the `resource` parameter on authorization + token requests so the
# issued token is audience-bound to the target MCP server. Fire AAK-OAUTH-007
# when the file drives an OAuth token-acquisition flow (or advertises an OAuth
# authorization/token endpoint) but never sets the `resource` parameter.
_TOKEN_ACQUISITION_RE = re.compile(
    r"grant_type['\"]?\s*[:=]"
    r"|\bauthorization_endpoint\b|\btoken_endpoint\b"
    r"|\bauthorize\s*\("
    r"|response_type['\"]?\s*[:=]\s*['\"]?code"
    r"|/(?:oauth2?/)?(?:authorize|token)\b",
    re.IGNORECASE,
)
# In a data file the flow has to be part of the data: a `grant_type`,
# `authorization_endpoint` or `token_endpoint` key, `response_type: code`, or
# a value that is wholly a token or authorization URL (a quoted string, a bare
# YAML value or a list item, optionally with a query). The scanner read
# .json/.yaml/.yml/.toml files with the code pattern above, so prose that
# mentions OAuth and a `/token` path was a token request: AAK's own
# case-study scan results (an evidence string quoting `curl -s
# https://auth.internal/token`) and the State of MCP baseline (a registry id,
# `ai.tachyo/token-safety`) both reported. Server metadata that advertises a
# `token_endpoint` key stays in scope. A value without a scheme may not
# start with `//`, or the colon of a URL inside prose (`curl
# https://auth.internal/token`) would start one. The path characters exclude
# `:`, `=`, `,`, brackets and braces, which every value start needs, so two
# value starts never share a run and a crafted line is read in linear time.
_DATA_SUFFIXES = frozenset({".json", ".yaml", ".yml", ".toml"})
_DATA_KEY_START = r"(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)"
_DATA_VALUE_START = r"(?:^[ \t]*(?:-[ \t]+)?|[:=\[,][ \t]*)"
_DATA_TOKEN_ACQUISITION_RE = re.compile(
    rf"""{_DATA_KEY_START}["']?(?:grant_type|authorization_endpoint|token_endpoint)["']?[ \t]*[:=]"""
    rf"""|{_DATA_KEY_START}["']?response_type["']?[ \t]*[:=][ \t]*["']?code\b"""
    rf"""|{_DATA_VALUE_START}["']?(?:https?://[^\s"'/]+|(?!//))(?:/[^\s"'?#:=,\[\]{{}}]*)?/(?:authorize|token)/?"""
    r"""(?:[?#][^\s"']*)?["']?[ \t]*(?:[,}\]#]|$)""",
    re.IGNORECASE | re.MULTILINE,
)
# Presence of the RFC 8707 `resource` indicator (query param, JSON/dict key,
# kwarg/assignment, or an explicit RFC-8707 marker). Also matches the RFC 9728
# protected-resource-metadata `resource` field so an MCP server's own metadata
# is not flagged.
_RESOURCE_PARAM_RE = re.compile(
    r"[?&]resource="
    r"|['\"]resource['\"]\s*[:=]"
    r"|\bresource\s*=\s*"
    r"|\bresource_indicators?\b"
    r"|\bRFC\s?8707\b",
    re.IGNORECASE,
)

# RFC 9728 Protected Resource Metadata (ratified MCP 2025-11-25 auth spec, MUST):
# a protected MCP server advertises its authorization server(s) via PRM at
# `/.well-known/oauth-protected-resource` and clients discover auth from it
# instead of carrying a static credential. Fire AAK-OAUTH-008 when an MCP OAuth
# surface shows no PRM discovery — a remote-server config with an inline
# credential, or server source enforcing bearer auth. Runs independent of the
# client-flow `_OAUTH_HINT` (remote configs rarely contain flow keywords).
_MCP_REMOTE_RE = re.compile(
    r'"type"\s*:\s*"(?:streamable-?http|http|sse|streamable)"'
    r'|"transport"\s*:\s*"(?:streamable-?http|http|sse|streamable)"'
    r'|"url"\s*:\s*"https?://',
    re.IGNORECASE,
)
# A static credential carried by the config. An `--oauth` argument is not one:
# it asks the client to run OAuth instead of sending a stored secret. The
# `\b--oauth\b` alternative that stood here could never match an argument (the
# `\b` needs a word character before the first hyphen, so it matched only glued
# text such as `x--oauth`) and is gone.
_MCP_INLINE_AUTH_RE = re.compile(
    r'"Authorization"\s*:'
    r"|\bBearer\b"
    r'|"auth"\s*:\s*\{'
    r'|"(?:access_token|api_key|token)"\s*:\s*"',
    re.IGNORECASE,
)
_MCP_SERVER_AUTH_RE = re.compile(
    r"\bWWW-Authenticate\b"
    r"|\bBearerAuthProvider\b|\bRequireAuthMiddleware\b|\brequire_auth\b",
    re.IGNORECASE,
)
_PRM_DISCOVERY_RE = re.compile(
    r"oauth-protected-resource"
    r"|protected[_-]?resource[_-]?metadata"
    r"|\bresource_metadata\b"
    r"|\bauthorization_servers\b"
    r"|\bRFC\s?9728\b",
    re.IGNORECASE,
)


def _iter_source(project_root: Path) -> list[Path]:
    out: list[Path] = []
    for path in project_root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in _SCAN_EXTS:
            continue
        if in_skip_dir(path, project_root):
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        out.append(path)
    return out


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _issuer_metadata_unchecked(text: str, rel: str) -> Finding | None:
    """AAK-OAUTH-009: the SDK's opt-out set to true, else discovery by hand that
    reads an endpoint out of the authorization server metadata in a file that never
    reads its `issuer`."""
    m = _SKIP_ISSUER_RE.search(text)
    if m is not None:
        return make_finding(
            "AAK-OAUTH-009", rel,
            f"`{m.group(0)}` turns off the RFC 8414 Section 3.3 check that the metadata's `issuer` is the "
            "issuer it was fetched for (MCP 2026-07-28, SEP-2468)",
            _line_at(text, m.start()),
        )
    if _AS_METADATA_PATH_RE.search(text) is None or _ISSUER_READ_RE.search(text) is not None:
        return None
    read = _ENDPOINT_READ_RE.search(text)
    if read is None:
        return None
    return make_finding(
        "AAK-OAUTH-009", rel,
        f"Authorization server metadata is fetched and `{read.group(0).strip()}` is used, but the file never "
        "reads the document's `issuer` to compare it with the issuer it was fetched for (RFC 8414 Section 3.3; MCP "
        "2026-07-28, SEP-2468)",
        _line_at(text, read.start()),
    )


def _normalised_iss_comparison(text: str, rel: str) -> Finding | None:
    """AAK-OAUTH-010, first arm: one line that names `iss`, compares, and runs a
    normaliser (`rstrip`, `lower`, `urlparse`, `new URL`, ...). Lines are read one
    at a time, so the file costs its length."""
    offset = 0
    for line in text.splitlines(keepends=True):
        if (_ISS_NAME_RE.search(line) and _COMPARISON_RE.search(line)
                and (norm := _NORMALISER_RE.search(line)) is not None):
            return make_finding(
                "AAK-OAUTH-010", rel,
                f"`iss` is compared after `{norm.group(0).strip()}` changes one side: RFC 9207 needs a simple "
                "string comparison, with no case folding, trailing-slash or other normalization (MCP 2026-07-28, "
                "SEP-2468)",
                _line_at(text, offset),
            )
        offset += len(line)
    return None


def _missing_iss_accepted(text: str, rel: str) -> Finding | None:
    """AAK-OAUTH-010, second arm: `iss` is compared only when present. Correct for
    a server whose metadata does not advertise `iss`; `scan` drops this finding
    when any file it reads names `authorization_response_iss_parameter_supported`."""
    m = _ISS_IF_PRESENT_RE.search(text)
    if m is None:
        return None
    return make_finding(
        "AAK-OAUTH-010", rel,
        f"`{m.group(0)}` compares `iss` only when the response has one, and no file here reads "
        "`authorization_response_iss_parameter_supported`, so a response without `iss` is accepted even from "
        "a server that advertises it (RFC 9207 Section 2.4; MCP 2026-07-28, SEP-2468)",
        _line_at(text, m.start()),
    )


def _check_file(path: Path, project_root: Path) -> list[Finding]:
    """Every finding of one file, the AAK-OAUTH-010 missing-`iss` arm included
    (`scan` alone knows whether another file reads the server's `iss` flag).
    `scripts/mcp_2026_07_28_readiness.py` calls this."""
    try:
        text = read_text_refusing(path, _MAX_FILE_BYTES, errors="replace")
    except OSError:
        return []
    rel = relative_posix(path, project_root)
    findings, missing_iss = _check_text(text, rel, path.suffix.lower())
    return findings + missing_iss


def _check_text(text: str, rel: str, suffix: str) -> tuple[list[Finding], list[Finding]]:
    """The file's findings, and apart from them its AAK-OAUTH-010 missing-`iss` one."""
    findings: list[Finding] = []
    missing_iss: list[Finding] = []
    code_file = suffix in _CODE_SUFFIXES

    # AAK-OAUTH-009 reads the SDK option and the metadata fetch, whatever words
    # the rest of the file uses.
    if code_file:
        unchecked = _issuer_metadata_unchecked(text, rel)
        if unchecked is not None:
            findings.append(unchecked)

    # AAK-OAUTH-008 runs first, independent of the client-flow hint: it targets
    # remote MCP server auth surfaces (configs + server source) that show no
    # RFC 9728 Protected Resource Metadata discovery.
    if not _PRM_DISCOVERY_RE.search(text):
        remote_auth = _MCP_REMOTE_RE.search(text) and _MCP_INLINE_AUTH_RE.search(text)
        anchor = _MCP_INLINE_AUTH_RE.search(text) if remote_auth else _MCP_SERVER_AUTH_RE.search(text)
        if anchor is not None:
            findings.append(
                make_finding(
                    "AAK-OAUTH-008",
                    rel,
                    "MCP OAuth surface has no RFC 9728 Protected Resource Metadata "
                    "discovery (`/.well-known/oauth-protected-resource`) — remote auth "
                    "relies on a static/embedded credential (resource-discovery gap; "
                    "2026-07-28 auth profile)",
                    line_number=find_line_number(text, anchor.group(0)),
                )
            )

    if not _OAUTH_HINT.search(text):
        return findings, missing_iss

    has_pkce = bool(_PKCE_PRESENT_RE.search(text))
    authorize_call = re.search(r"\bauthorize\s*\(|authorization_endpoint", text, re.IGNORECASE)

    if authorize_call and not has_pkce:
        findings.append(
            make_finding(
                "AAK-OAUTH-001",
                rel,
                "OAuth authorize call without PKCE fields (code_verifier/code_challenge)",
                line_number=find_line_number(text, authorize_call.group(0)),
            )
        )

    m_plain = _PKCE_PLAIN_RE.search(text)
    if m_plain:
        findings.append(
            make_finding(
                "AAK-OAUTH-002",
                rel,
                "PKCE code_challenge_method=plain (S256 is required)",
                line_number=find_line_number(text, m_plain.group(0)),
            )
        )

    m_tokenfwd = _TOKEN_FORWARD_RE.search(text)
    if m_tokenfwd:
        findings.append(
            make_finding(
                "AAK-OAUTH-003",
                rel,
                "Authorization header populated from inbound request (token passthrough)",
                line_number=find_line_number(text, m_tokenfwd.group(0)),
            )
        )

    m_redirect = _WILDCARD_REDIRECT_RE.search(text)
    if m_redirect:
        findings.append(
            make_finding(
                "AAK-OAUTH-004",
                rel,
                f"Wildcard or overly-broad redirect_uri: {m_redirect.group(0)!r}",
                line_number=find_line_number(text, m_redirect.group(0)),
            )
        )

    if _BEARER_ONLY_RE.search(text) and not _DPOP_HINT_RE.search(text) and "Authorization" in text:
        findings.append(
            make_finding(
                "AAK-OAUTH-005",
                rel,
                "Bearer-only auth; no DPoP/mTLS proof-of-possession detected",
            )
        )

    m_authcode = _AUTHCODE_FLOW_RE.search(text)
    if m_authcode and not _ISS_PRESENT_RE.search(text):
        findings.append(
            make_finding(
                "AAK-OAUTH-006",
                rel,
                "OAuth authorization-code response handled without validating the "
                "`iss` parameter (RFC 9207 / MCP 2026-07-28 SEP-2468)",
                line_number=find_line_number(text, m_authcode.group(0)),
            )
        )

    if code_file and _ISS_NAME_RE.search(text):
        normalised = _normalised_iss_comparison(text, rel)
        if normalised is not None:
            findings.append(normalised)
        accepted = _missing_iss_accepted(text, rel)
        if accepted is not None:
            missing_iss.append(accepted)

    data_file = suffix in _DATA_SUFFIXES
    m_flow = (_DATA_TOKEN_ACQUISITION_RE if data_file else _TOKEN_ACQUISITION_RE).search(text)
    if m_flow and not _RESOURCE_PARAM_RE.search(text):
        findings.append(
            make_finding(
                "AAK-OAUTH-007",
                rel,
                "OAuth flow builds authorization/token requests without the RFC 8707 "
                "`resource` parameter (Resource Indicators) — issued tokens are not "
                "audience-bound to this MCP server (MCP 2025-11-25 auth spec)",
                line_number=(
                    text.count("\n", 0, m_flow.start()) + 1
                    if data_file
                    else find_line_number(text, m_flow.group(0))
                ),
            )
        )

    return findings, missing_iss


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """OAuth flow and metadata findings in source and config files.

    AAK-OAUTH-010's missing-`iss` arm is kept until every file is read: a project
    any of whose files names `authorization_response_iss_parameter_supported` (or
    Gemini CLI's camel-case key) is taken to key its rejection on it.
    """
    findings: list[Finding] = []
    missing_iss: list[Finding] = []
    flag_read = False
    scanned: set[str] = set()
    for path in _iter_source(project_root):
        rel = relative_posix(path, project_root)
        scanned.add(rel)
        try:
            text = read_text_refusing(path, _MAX_FILE_BYTES, errors="replace")
        except OSError:
            continue
        found, accepted = _check_text(text, rel, path.suffix.lower())
        findings.extend(found)
        missing_iss.extend(accepted)
        flag_read = flag_read or _ISS_SUPPORTED_RE.search(text) is not None
    if not flag_read:
        findings.extend(missing_iss)
    return findings, scanned
