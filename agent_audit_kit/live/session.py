"""One live MCP session: agree a protocol version, then list tools, prompts and resources.

Version negotiation, newest first (`SUPPORTED_VERSIONS`):

1. A modern probe: `server/discover` with the 2026-07-28 envelope in
   `params._meta` (version, empty client capabilities, client info). A result
   naming `supportedVersions` is a modern server: the newest version both sides
   support is used, and every list request carries the same envelope. An
   `UnsupportedProtocolVersion` error (`-32022`) with `data.supported` is tried
   again once with the newest shared version.
2. Anything else (another error, an HTTP error without a JSON-RPC answer, no
   answer within `PROBE_SECONDS`, a stdio server that exited) means an earlier
   revision. The fallback is not keyed to one error code, as the 2026-07-28
   versioning rules require. A stdio server that exited after the probe is
   started again once. Then `initialize` offers `LEGACY_OFFER` with empty
   capabilities; the server's answer must be a revision in
   `SUPPORTED_VERSIONS`, and `notifications/initialized` follows.

Listing: `tools/list`, `prompts/list` and `resources/list`, each only when the
server's capabilities name it, each paged by `cursor` / `nextCursor` up to
`MAX_PAGES` pages and `MAX_ITEMS` items. A result whose `resultType` is present
and not `complete` is a failure: `--live` answers no request for input.

The transport (`stdio.StdioChannel`, `http.HttpTransport`) owns the wire and
the send guard; this module only decides what to send next.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from agent_audit_kit import __version__
from agent_audit_kit.mcp_wire.jsonrpc import UNSUPPORTED_PROTOCOL_VERSION
from agent_audit_kit.mcp_wire.versions import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    MODERN,
    PROTOCOL_VERSION_META_KEY,
    era,
)

#: The revisions `--live` speaks, newest first. 2024-11-05 is accepted from an
#: `initialize` answer: its lists are the ones every later revision kept.
SUPPORTED_VERSIONS: tuple[str, ...] = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
#: What `initialize` offers a server that did not answer the modern probe.
LEGACY_OFFER = "2025-11-25"
#: How long the modern probe waits before falling back.
PROBE_SECONDS = 5.0
#: Pages read per list, and items kept per list.
MAX_PAGES = 50
MAX_ITEMS = 2000

CLIENT_INFO: dict[str, str] = {"name": "agent-audit-kit", "version": __version__}

#: (capability, method, result key) for each list, in the order they are read.
LISTS: tuple[tuple[str, str, str], ...] = (
    ("tools", "tools/list", "tools"),
    ("prompts", "prompts/list", "prompts"),
    ("resources", "resources/list", "resources"),
)


class LiveOutcome(Exception):
    """Why a server was not (fully) listed; the message is the reason shown."""


class Skipped(LiveOutcome):
    """Not contacted, by policy: AAK-LIVE-001."""


class Failed(LiveOutcome):
    """Contacted and not listed: AAK-LIVE-002."""


class NoAnswer(Failed):
    """No answer before the time allowed."""


class PeerGone(Failed):
    """The process exited or the connection closed before an answer."""


class HttpStatus(Failed):
    """An HTTP error status with no JSON-RPC answer in its body."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class Deadline:
    """The time one server has left, from its start to its last list."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._end = time.monotonic() + seconds

    def left(self) -> float:
        return max(self._end - time.monotonic(), 0.0)

    def within(self, cap: float) -> float:
        """The time left, at most `cap`."""
        return min(cap, self.left())


@dataclass(frozen=True)
class Reply:
    """A JSON-RPC answer: its `result`, or its `error` object."""

    result: Any = None
    error: dict[str, Any] | None = None


class Transport(Protocol):
    """What a session needs from a transport."""

    kind: str

    def call(self, method: str, params: dict[str, Any] | None, timeout: float) -> Reply: ...

    def notify(self, method: str, params: dict[str, Any] | None) -> None: ...

    def negotiated(self, version: str, modern: bool) -> None: ...

    def exited(self) -> bool: ...

    def restart(self) -> bool: ...

    def legacy_refused(self, exc: HttpStatus) -> LiveOutcome: ...


@dataclass
class Listing:
    """What a session found: the version agreed, the server's own description and
    instructions, the three lists, and why a list stopped short, if one did."""

    version: str
    modern: bool
    server_info: Any = None
    tools: list[Any] = field(default_factory=list)
    prompts: list[Any] = field(default_factory=list)
    resources: list[Any] = field(default_factory=list)
    cut: list[str] = field(default_factory=list)
    instructions: str | None = None


def envelope(version: str) -> dict[str, Any]:
    """The 2026-07-28 per-request `_meta` for `version`."""
    return {
        PROTOCOL_VERSION_META_KEY: version,
        CLIENT_CAPABILITIES_META_KEY: {},
        CLIENT_INFO_META_KEY: dict(CLIENT_INFO),
    }


def _error_text(error: dict[str, Any]) -> str:
    message = str(error.get("message", ""))[:200]
    return f"error {error.get('code')}: {message}"


def _supported(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _shared(theirs: list[str]) -> str | None:
    return next((v for v in SUPPORTED_VERSIONS if v in theirs), None)


@dataclass(frozen=True)
class _Decided:
    """The probe's verdict: modern with this version and these capabilities, or legacy."""

    version: str | None = None
    capabilities: dict[str, Any] = field(default_factory=dict)
    server_info: Any = None
    instructions: str | None = None


def _instructions(result: dict[str, Any]) -> str | None:
    """The `instructions` a `server/discover` or `initialize` answer gave, when text."""
    value = result.get("instructions")
    return value if isinstance(value, str) else None


def _probe(transport: Transport, version: str, deadline: Deadline) -> Reply | None:
    try:
        return transport.call("server/discover", {"_meta": envelope(version)}, deadline.within(PROBE_SECONDS))
    except (NoAnswer, PeerGone, HttpStatus):
        return None


def _read_discover(transport: Transport, reply: Reply | None, deadline: Deadline, retried: bool) -> _Decided:
    """What a `server/discover` answer says; `_Decided()` (no version) means legacy."""
    if reply is None:
        return _Decided()
    if reply.error is not None:
        data = reply.error.get("data")
        theirs = _supported(data.get("supported")) if isinstance(data, dict) else []
        if reply.error.get("code") != UNSUPPORTED_PROTOCOL_VERSION or not theirs:
            return _Decided()
        shared = _shared(theirs)
        if shared is None:
            raise Failed(f"no common protocol version; the server supports {', '.join(theirs[:8])}")
        if era(shared) != MODERN or retried:
            return _Decided()
        return _read_discover(transport, _probe(transport, shared, deadline), deadline, retried=True)
    result = reply.result
    if not isinstance(result, dict) or "supportedVersions" not in result:
        return _Decided()
    theirs = _supported(result.get("supportedVersions"))
    shared = _shared(theirs)
    if shared is None:
        raise Failed(f"no common protocol version; the server supports {', '.join(theirs[:8]) or 'none'}")
    if era(shared) != MODERN:
        return _Decided()
    capabilities = result.get("capabilities")
    return _Decided(shared, capabilities if isinstance(capabilities, dict) else {}, result.get("serverInfo"),
                    _instructions(result))


def _legacy(transport: Transport, deadline: Deadline) -> _Decided:
    params = {"protocolVersion": LEGACY_OFFER, "capabilities": {}, "clientInfo": dict(CLIENT_INFO)}
    try:
        reply = transport.call("initialize", params, deadline.left())
    except HttpStatus as exc:
        raise transport.legacy_refused(exc) from exc
    if reply.error is not None:
        raise Failed(f"initialize answered {_error_text(reply.error)}")
    result = reply.result
    if not isinstance(result, dict):
        raise Failed("initialize answered no result object")
    answered = result.get("protocolVersion")
    if not isinstance(answered, str) or answered not in SUPPORTED_VERSIONS or era(answered) == MODERN:
        raise Failed(f"no common protocol version; the server answered initialize with {answered!r}")
    transport.negotiated(answered, modern=False)
    transport.notify("notifications/initialized", None)
    capabilities = result.get("capabilities")
    return _Decided(answered, capabilities if isinstance(capabilities, dict) else {}, result.get("serverInfo"),
                    _instructions(result))


def negotiate(transport: Transport, deadline: Deadline) -> tuple[_Decided, bool]:
    """The version agreed and whether it is the modern one (the module docstring has the order)."""
    decided = _read_discover(transport, _probe(transport, SUPPORTED_VERSIONS[0], deadline), deadline, False)
    if decided.version is not None:
        transport.negotiated(decided.version, modern=True)
        return decided, True
    if deadline.left() <= 0:
        raise NoAnswer(f"no answer within {deadline.seconds:.0f} s")
    if transport.exited() and not transport.restart():
        raise PeerGone("the server exited after the version probe and again after a restart")
    return _legacy(transport, deadline), False


def _paged(transport: Transport, method: str, key: str, decided: _Decided, modern: bool,
           deadline: Deadline) -> tuple[list[Any], str | None]:
    items: list[Any] = []
    cursor: str | None = None
    for _page in range(MAX_PAGES):
        params: dict[str, Any] = {}
        if cursor is not None:
            params["cursor"] = cursor
        if modern and decided.version is not None:
            params["_meta"] = envelope(decided.version)
        if deadline.left() <= 0:
            raise NoAnswer(f"no answer to {method} within {deadline.seconds:.0f} s")
        reply = transport.call(method, params or None, deadline.left())
        if reply.error is not None:
            raise Failed(f"{method} answered {_error_text(reply.error)}")
        result = reply.result
        if not isinstance(result, dict):
            raise Failed(f"{method} answered no result object")
        result_type = result.get("resultType")
        if result_type is not None and result_type != "complete":
            raise Failed(f"{method} answered resultType {str(result_type)[:40]!r}; --live answers no request for input")
        page = result.get(key)
        if not isinstance(page, list):
            raise Failed(f"{method} answered without a {key} array")
        room = MAX_ITEMS - len(items)
        items.extend(page[:room])
        following = result.get("nextCursor")
        if len(page) > room or (len(items) >= MAX_ITEMS and isinstance(following, str)):
            return items, f"{method} stopped at {MAX_ITEMS:,} items"
        if not isinstance(following, str):
            return items, None
        cursor = following
    return items, f"{method} stopped after {MAX_PAGES} pages"


def list_server(transport: Transport, deadline: Deadline) -> Listing:
    """Negotiate, then read every list the server's capabilities name."""
    decided, modern = negotiate(transport, deadline)
    listing = Listing(version=str(decided.version), modern=modern, server_info=decided.server_info,
                      instructions=decided.instructions)
    for capability, method, key in LISTS:
        if not isinstance(decided.capabilities.get(capability), dict):
            continue
        items, cut = _paged(transport, method, key, decided, modern, deadline)
        setattr(listing, key, items)
        if cut is not None:
            listing.cut.append(cut)
    return listing
