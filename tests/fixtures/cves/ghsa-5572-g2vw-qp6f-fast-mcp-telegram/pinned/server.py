"""Shape of fast-mcp-telegram 0.46.0 (GHSA-5572-g2vw-qp6f fixed), trimmed.

`_resolve_and_validate_url` resolves the hostname once and returns the addresses it
approved; `_get_pinned` dials each of them literally through `pin_url_to_ip`, with
the original Host header and TLS SNI and redirects off, so the check and the
connection use one answer. Upstream keeps the guard and `pin_url_to_ip` in
`src/tools/messages/security.py` and the download in `file_handling.py`; one file
here, with the upstream names.

AAK-SSRF-TOCTOU-001 is quiet on this file.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse, urlunparse

import httpx


def _resolve_and_validate_url(url: str) -> tuple[bool, str, list[str]]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Only HTTP/HTTPS URLs allowed, got: {parsed.scheme}", []
    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL: no hostname", []
    try:
        addrinfo = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"DNS resolution failed for: {hostname}", []
    validated_ips: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in addrinfo:
        ip_str = sockaddr[0]
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return False, f"Private/link-local IP blocked after DNS resolution: {hostname}", []
        validated_ips.append(ip_str)
    if not validated_ips:
        return False, f"DNS resolution returned no addresses for: {hostname}", []
    return True, "", validated_ips


def pin_url_to_ip(url: str, ip: str) -> tuple[str, dict[str, str]]:
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    ip_literal = f"[{ip}]" if ":" in ip else ip
    netloc = ip_literal if parsed.port is None else f"{ip_literal}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc)), {"Host": hostname}


async def _get_pinned(http_client: httpx.AsyncClient, url: str, pinned_ips: list[str]) -> httpx.Response:
    hostname = urlparse(url).hostname or ""
    last_exc: Exception | None = None
    for ip in pinned_ips:
        pinned_url, headers = pin_url_to_ip(url, ip)
        try:
            return await http_client.get(
                pinned_url,
                headers=headers,
                follow_redirects=False,
                extensions={"sni_hostname": hostname},
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last_exc = exc
    raise ValueError(f"Could not connect to any validated address for {url}: {last_exc!s}")


async def _download_single_file(http_client: httpx.AsyncClient, url: str) -> bytes:
    is_safe, error_msg, pinned_ips = _resolve_and_validate_url(url)
    if not is_safe:
        raise ValueError(f"Unsafe URL blocked: {error_msg}")
    response = await _get_pinned(http_client, url, pinned_ips)
    response.raise_for_status()
    return response.content
