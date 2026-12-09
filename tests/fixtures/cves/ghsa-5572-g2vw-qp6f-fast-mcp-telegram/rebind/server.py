"""Shape of fast-mcp-telegram 0.45.0 (GHSA-5572-g2vw-qp6f), trimmed.

From 0.30.1 `_validate_url_security` resolves the hostname and refuses a loopback,
private or link-local answer. The download then hands the same URL to httpx, which
resolves the name again at connect time, so a rebinding name answers the guard with
a public address and the connection with an internal one. Upstream keeps the guard in
`src/tools/messages/security.py` and the download in `file_handling.py`; one file
here, with the upstream names. 0.30.1 to 0.45.0 have this shape.

AAK-SSRF-TOCTOU-001 fires on the fetch below.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import httpx


def _validate_url_security(url: str) -> tuple[bool, str]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Only HTTP/HTTPS URLs allowed, got: {parsed.scheme}"
    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL: no hostname"
    try:
        addrinfo = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"DNS resolution failed for: {hostname}"
    for _family, _type, _proto, _canonname, sockaddr in addrinfo:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return False, f"Private/link-local IP blocked after DNS resolution: {hostname}"
    return True, ""


async def _download_single_file(http_client: httpx.AsyncClient, url: str) -> bytes:
    is_safe, error_msg = _validate_url_security(url)
    if not is_safe:
        raise ValueError(f"Unsafe URL blocked: {error_msg}")
    response = await http_client.get(url, follow_redirects=False)
    response.raise_for_status()
    return response.content
