"""Recipe for AAK-TRANSPORT-001: a server reached at `http://` or `ws://` off this machine.

The URL's scheme becomes `https://` or `wss://`; host, port and path stay. UNSAFE:
the server must answer TLS at that address, which AAK cannot see, so the client
may stop reaching it. A loopback URL is never reported, so never rewritten, and a
URL in a spelling a client reads as cleartext but that does not open with the
scheme (`http:/host`, a leading space) is left for the user, since rewriting it
means choosing how the client parses it.

Only the plain-JSON server maps (`mcpServers`, VS Code's `servers`) are rewritten
(`_json_config`); the server is the one the finding's evidence names.
"""

from __future__ import annotations

import re

from agent_audit_kit.autofix._json_config import named_server, read_config, write_config
from agent_audit_kit.autofix._recipe import UNSAFE, FixRequest, Recipe
from agent_audit_kit.fix import FixAction
from agent_audit_kit.scanners._helpers import is_loopback_url, mcp_server_maps

RULE = "AAK-TRANSPORT-001"
_SCHEME_RE = re.compile(r"(http|ws)(?=://)", re.IGNORECASE)
_SECURE = {"http": "https", "ws": "wss"}


def _fix_cleartext_url(request: FixRequest) -> FixAction | None:
    """Move the named server's cleartext URL to `https://` or `wss://`."""
    from agent_audit_kit.scanners.transport_security import _cleartext_scheme

    read = read_config(request)
    if isinstance(read, FixAction):
        return read
    raw, data = read
    wanted = named_server(request)
    swaps: list[tuple[str, str]] = []
    odd: list[str] = []
    for _key, servers in mcp_server_maps(data, request.path):
        for name, cfg in servers.items():
            if (wanted is not None and name != wanted) or not isinstance(cfg, dict):
                continue
            url = cfg.get("url")
            if not isinstance(url, str) or not _cleartext_scheme(url) or is_loopback_url(url):
                continue
            m = _SCHEME_RE.match(url)
            if m is None:
                odd.append(name)
                continue
            cfg["url"] = _SECURE[m.group(1).lower()] + url[m.end():]
            swaps.append((url, cfg["url"]))
    if not swaps:
        if odd:
            return FixAction(RULE, str(request.path),
                             f"Left server '{odd[0]}' as it is: its URL is not written as `http://` or `ws://` "
                             "at its start, so the scheme to change is the client's reading; fix it by hand",
                             False)
        return None
    refused = write_config(request, raw, data, swaps)
    if refused is not None:
        return FixAction(RULE, str(request.path), f"Failed to fix: {refused}", False)
    shown = ", ".join(new.split("://", 1)[0] + "://" for _old, new in swaps)
    return FixAction(
        RULE, str(request.path),
        f"Moved {len(swaps)} server URL(s) to {shown} (the server must answer TLS there)",
        not request.dry_run, writes=True,
    )


RECIPES: dict[str, Recipe] = {
    RULE: Recipe(_fix_cleartext_url, UNSAFE,
                 "Moves a non-loopback `http://` or `ws://` server URL to `https://` or `wss://`."),
}
