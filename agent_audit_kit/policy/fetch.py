"""Downloading an org policy from a pinned https URL (`--allow-policy-fetch`).

The one network use of an org policy, and only when `--allow-policy-fetch` is on
the command line: no config key or environment variable turns it on, since a
repository's `extends` may name the URL. What it does:

* `https` only, on every hop: a redirect is followed (at most `MAX_REDIRECTS`)
  only to another https URL, and never to one with credentials in it;
* each host is resolved once and the connection goes to the address that
  passed: an address `live.http.address_class` calls anything but public
  (loopback, private, CGNAT, link-local, cloud metadata, multicast, unspecified,
  reserved) is never contacted, so a policy URL cannot reach a service inside the
  runner's network;
* TLS is verified with the platform's trust store and the URL's host name;
  no proxy is used;
* one GET with a User-Agent naming AgentAuditKit and `Accept`, no cookie, no
  authorization header, nothing from the project;
* at most `MAX_BYTES` (1 MB) are read, and the whole fetch, redirects included,
  stops after `TIMEOUT_SECONDS` (10 s).

The caller checks the bytes against the URL's `#sha256=` pin before they are
parsed (`policy.source`). A private policy is downloaded by the CI system with
its own credentials and passed as a path.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from agent_audit_kit import __version__
from agent_audit_kit.policy.model import PolicyError
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES

__all__ = ["ACCEPTED_CLASSES", "MAX_BYTES", "MAX_REDIRECTS", "TIMEOUT_SECONDS", "fetch"]

#: Seconds the whole fetch may take, redirects included.
TIMEOUT_SECONDS = 10.0
#: The most bytes read from a response.
MAX_BYTES = CONFIG_MAX_BYTES
#: The most redirects followed.
MAX_REDIRECTS = 3
#: Address classes (`live.http.address_class`) a policy fetch connects to.
ACCEPTED_CLASSES: frozenset[str] = frozenset({"public"})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_CHUNK = 65536


def _context() -> ssl.SSLContext:
    """The TLS context: the platform's trust store, host names checked, TLS 1.2 at least."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _left(deadline: float, url: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise PolicyError(f"fetching the policy from {_shown(url)} took longer than {TIMEOUT_SECONDS:.0f} s")
    return remaining


def _shown(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def _resolve(host: str, port: int, deadline: float, url: str) -> str:
    """The address to connect to: the first the name resolves to whose class is accepted."""
    from agent_audit_kit.live.http import address_class

    box: dict[str, Any] = {}

    def lookup() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            box["error"] = exc

    worker = threading.Thread(target=lookup, name="aak-policy-resolve", daemon=True)
    worker.start()
    worker.join(_left(deadline, url))
    if worker.is_alive():
        raise PolicyError(f"{host} did not resolve within {TIMEOUT_SECONDS:.0f} s")
    if "error" in box:
        raise PolicyError(f"{host} does not resolve ({box['error']})")
    found = [(str(info[4][0]), address_class(str(info[4][0]))) for info in box.get("infos", [])]
    for address, kind in found:
        if kind in ACCEPTED_CLASSES:
            return address
    if not found:
        raise PolicyError(f"{host} resolves to no address")
    address, kind = found[0]
    raise PolicyError(f"{host} resolves to the {kind} address {address}; a policy is fetched only from a public address")


def _checked(url: str) -> tuple[str, int, str]:
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise PolicyError(f"a policy is fetched over https only; {_shown(url)} is {parts.scheme or 'no'} scheme")
    if parts.username is not None or parts.password is not None:
        raise PolicyError("a policy URL, or a redirect, carries no credentials")
    if not parts.hostname:
        raise PolicyError(f"{_shown(url)} names no host")
    try:
        port = parts.port or 443
    except ValueError:
        raise PolicyError(f"{_shown(url)} names a port that is not a number") from None
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return parts.hostname, port, target


def _body(connection: http.client.HTTPConnection, response: http.client.HTTPResponse, deadline: float,
          url: str) -> bytes:
    """The response body, one socket read at a time, each given only the time left."""
    chunks: list[bytes] = []
    size = 0
    while True:
        if connection.sock is not None:
            connection.sock.settimeout(_left(deadline, url))
        chunk = response.read1(_CHUNK)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_BYTES:
            raise PolicyError(f"the policy at {_shown(url)} is larger than {MAX_BYTES:,} bytes")
        chunks.append(chunk)


def fetch(url: str) -> bytes:
    """The bytes at `url`, an https URL, within the bounds above.

    Raises:
        PolicyError: a refused scheme, credentials or address, a status other
            than 200 after the redirects, too many redirects, a TLS or network
            error, more than `MAX_BYTES`, or more than `TIMEOUT_SECONDS`.
    """
    from agent_audit_kit.live.http import _PinnedHTTPSConnection

    deadline = time.monotonic() + TIMEOUT_SECONDS
    for _hop in range(MAX_REDIRECTS + 1):
        host, port, target = _checked(url)
        address = _resolve(host, port, deadline, url)
        connection = _PinnedHTTPSConnection(host, port, address, _left(deadline, url), _context())
        try:
            connection.request("GET", target, headers={
                "User-Agent": f"AgentAuditKit/{__version__} (org policy)", "Accept": "application/yaml, text/plain, */*",
            })
            response = connection.getresponse()
            if response.status in _REDIRECTS:
                location = response.getheader("Location") or ""
                if not location:
                    raise PolicyError(f"{_shown(url)} answered {response.status} with no Location")
                url = urljoin(url, location)
                continue
            if response.status != 200:
                raise PolicyError(f"{_shown(url)} answered HTTP {response.status}")
            return _body(connection, response, deadline, url)
        except (OSError, http.client.HTTPException) as exc:
            raise PolicyError(f"fetching the policy from {_shown(url)} failed ({type(exc).__name__}: {exc})") from None
        finally:
            connection.close()
    raise PolicyError(f"the policy URL redirected more than {MAX_REDIRECTS} times")
