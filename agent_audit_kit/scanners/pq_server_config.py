"""AAK-PQC-KEX-004 and -005: server, proxy and SSH configs that leave no post-quantum key exchange.

Servers now offer a hybrid post-quantum key exchange by default: OpenSSL 3.5 and later (and so
nginx and HAProxy built on it) start their group list with X25519MLKEM768, Go 1.24 and later
(Caddy 2.10, Traefik 3.5) offer it, Envoy 1.40 adds it to its default ECDH curves, and OpenSSH
10.0 uses mlkem768x25519-sha256 by default. A config file only takes that away when someone
writes a setting that replaces the default. These rules read the settings a developer wrote and
can undo:

* **AAK-PQC-KEX-004** reads TLS server and proxy configs. It fires on an explicit group list that
  names no ML-KEM group, every name in it known (`_crypto_assets.parse_group_list`; a list that
  keeps the default through `auto` or `DEFAULT`, names a group this module cannot name, or is a
  template variable stands down), on a setting that caps TLS below 1.3 (the hybrid groups are
  defined for TLS 1.3 only, RFC 10024), and on Envoy's runtime flag that takes the hybrid back
  out of its default:

  - nginx (any file ending `.conf` or holding `.conf.`, any file named for nginx, any file in a
    `nginx`, `sites-available`, `sites-enabled`, `conf.d`, `http.d` or `stream.d` directory):
    `ssl_ecdh_curve`, `ssl_conf_command Groups|Curves|MaxProtocol`, and `ssl_protocols` without
    `TLSv1.3`. Statements are tokenised as nginx does (`;`, braces, `#` comments at a token's
    start, quotes), so one split across lines or sharing a line is read. The `proxy_ssl_*`,
    `grpc_ssl_*` and `uwsgi_ssl_*` directives, which set nginx's own connections to upstreams,
    are not read.
  - OpenSSL config (`*.cnf`, or a file named `openssl*`): `Groups`, `Curves` and `MaxProtocol`
    in each section the file's own `openssl_conf` -> `ssl_conf` chain names, or, in a file with
    no `openssl_conf`, in a section whose name holds `system_default`. Names are matched
    case-insensitively with anything before a first `.` dropped, as config(5) and SSL_CONF_cmd
    say; the last value in a section wins, as each later SSL_CONF call overrides the one before.
  - HAProxy (`*.cfg`, or a file named `haproxy*`): `ssl-default-bind-curves`,
    `ssl-default-bind-options`, and the `curves`, `ecdhe`, `ssl-max-ver`, `no-tlsv13` and
    `force-sslv3` / `force-tlsv10/11/12` options of a `bind` line.
  - Caddy: `curves` and `protocols <min> <max>` inside a `tls` block of a Caddyfile
    (`Caddyfile*`, `*.caddyfile`, `*.caddy`), and `curves` / `protocol_max` in a JSON file that
    holds `tls_connection_policies`.
  - Envoy: `ecdh_curves` (and the JSON spelling `ecdhCurves`, which Istio's `tlsDefaults` and
    Envoy Gateway's `ClientTrafficPolicy` also use), `tls_maximum_protocol_version`, and
    `pqc_default_ecdh_curves: false`, in YAML, JSON or TOML.
  - Traefik: `curvePreferences` and `maxVersion: VersionTLS10|11|12` in YAML, JSON or TOML
    (the file provider and the `TLSOption` resource spell them the same).

* **AAK-PQC-KEX-005** reads OpenSSH configs (`sshd_config*`, `ssh_config*`, any file in a
  `sshd_config.d` or `ssh_config.d` directory, and `.ssh/config`): the first `KexAlgorithms` each
  scope obtains, with OpenSSH's semantics. A plain list replaces the default, so it fires when
  every name is known and none is post-quantum; `+` appends to the default and `^` puts names at
  its head, so both keep it and stand down; `-` removes names (wildcards allowed) from the
  default, so it fires only when no post-quantum method of OpenSSH 10's default survives.
  `WarnWeakCrypto` silences OpenSSH's warning about a non-post-quantum exchange but does not
  change the exchange, so it is recorded for the CBOM only.

Every reader is one pass over its file: nginx through one tokenising regex, the rest line by
line, the flow lists of structured files through regexes whose list body stops at the next
bracket, and line numbers from one index of line starts. A `-` pattern is matched only against
the post-quantum names of the default still standing, by a two-pointer glob, never a compiled
pattern per entry.
"""

from __future__ import annotations

import bisect
import os
import re
from dataclasses import dataclass
from pathlib import Path

from agent_audit_kit.models import Finding

from ._crypto_assets import (
    SSH_KEX_CLASSICAL,
    SSH_KEX_POST_QUANTUM,
    SSH_KEX_SIGNALS,
    CryptoAsset,
    GroupList,
    TlsGroup,
    parse_group_list,
)
from ._helpers import CONFIG_MAX_BYTES, kept_dirs, linear_find, make_finding, read_text_capped

TLS_RULE = "AAK-PQC-KEX-004"
SSH_RULE = "AAK-PQC-KEX-005"
_SOURCE = "pq_server_config"
_SHOWN = 160

_OPENSSL_DEFAULT = "OpenSSL's default list, which starts with X25519MLKEM768 from OpenSSL 3.5"
_CADDY_DEFAULT = "Caddy's default curves, which include x25519mlkem768 from Caddy 2.10"
_ENVOY_DEFAULT = "Envoy's default ECDH curves, which include X25519MLKEM768 from Envoy 1.40"
_GO_DEFAULT = "Go's default key exchanges, which include X25519MLKEM768 from Go 1.24 (Traefik 3.5)"
_TLS13 = "and the ML-KEM hybrid groups are defined for TLS 1.3 only (RFC 10024), so it removes them"

#: OpenSSH's default KexAlgorithms as sshd_config(5) and ssh_config(5) give them: sshd dropped
#: the finite-field groups in 10.0, the client keeps them. Only the post-quantum names decide a
#: `-` list, and they head both.
_SSHD_DEFAULT = (
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
)
_PQ_DEFAULTS = tuple(m for m in _SSHD_DEFAULT if m in SSH_KEX_POST_QUANTUM)
_SSH_KNOWN = SSH_KEX_POST_QUANTUM | SSH_KEX_CLASSICAL | SSH_KEX_SIGNALS


@dataclass(frozen=True)
class _Setting:
    """One explicit setting a reader parsed, whether or not it fires.

    Attributes:
        rel: POSIX path relative to the project root.
        line: 1-based line of the setting.
        product: What reads it (`nginx`, `OpenSSL config`, `sshd`, ...).
        setting: The key as written (`ssl_ecdh_curve`, `Groups`, `KexAlgorithms`).
        value: The value as written (a list's names joined by spaces).
        protocol: `TLS` or `SSH`.
        written: The setting as evidence shows it.
        context: Where it sits (`in [system_default_sect]`, `on a bind line`), or "".
        groups: The TLS groups the value names.
        kex: The SSH key-exchange methods the value names.
        max_version: The protocol cap the value sets, if any.
        verdict: Evidence text when the rule fires, else None.
        note: An `include` the reader did not follow, or "".
    """

    rel: str
    line: int
    product: str
    setting: str
    value: str
    protocol: str
    written: str
    context: str = ""
    groups: tuple[TlsGroup, ...] = ()
    kex: tuple[str, ...] = ()
    max_version: str | None = None
    verdict: str | None = None
    note: str = ""


class _Lines:
    """One index of a text's line starts, for line numbers at match offsets."""

    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)


def _has(text: str, *keys: str) -> bool:
    return any(linear_find(text, key) >= 0 for key in keys)


def _unquote(word: str) -> str:
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def _shown(value: str) -> str:
    return value if len(value) <= _SHOWN else value[:_SHOWN] + "..."


def _group_verdict(groups: GroupList, default: str) -> str | None:
    if groups.offers_post_quantum is not False:
        return None
    names = ", ".join(g.name for g in groups.groups)
    return (f"names only classical groups ({_shown(names)}): an explicit list replaces {default}, so it "
            "removes the hybrid group that default offers")


def _cap_verdict(shown: str) -> str:
    return f"caps TLS at {shown}, {_TLS13}"


# ---- nginx --------------------------------------------------------------------------------------

#: A comment at a token's start, a quoted string, a statement or block delimiter, or a word
#: (which may hold `${VAR}`, as an envsubst template does).
_NGINX_TOKEN_RE = re.compile(
    r"#[^\n]*|\"(?:[^\"\\\n]|\\.)*\"?|'(?:[^'\\\n]|\\.)*'?|[;{}]|(?:\$\{[^{}\s;]*\}|[^\s;{}\"'])+"
)
_NGINX_PROTOCOLS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"})
_OPENSSL_CAPS = frozenset({"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"})


def _nginx_statements(text: str) -> list[tuple[int, list[str]]]:
    """Each `;`-terminated statement: (offset of its first word, its words unquoted)."""
    out: list[tuple[int, list[str]]] = []
    words: list[str] = []
    start = -1
    for match in _NGINX_TOKEN_RE.finditer(text):
        token = match.group(0)
        if token[0] == "#":
            continue
        if token in (";", "{", "}"):
            if token == ";" and words:
                out.append((start, words))
            words = []
            continue
        if not words:
            start = match.start()
        words.append(_unquote(token))
    return out


def _stock_include(words: list[str]) -> bool:
    """An `include` of a file nginx ships that holds no TLS settings (`mime.types`, `*_params`)."""
    target = words[-1].rsplit("/", 1)[-1] if len(words) == 2 else ""
    return target.endswith(".types") or target.endswith("_params")


def _conf_command(name: str) -> str:
    """An SSL_CONF command name as OpenSSL matches it: case-insensitive, any `prefix.` dropped."""
    return name.partition(".")[2].lower() if "." in name else name.lower()


def _nginx(rel: str, text: str) -> list[_Setting]:
    if not _has(text, "ssl_ecdh_curve", "ssl_conf_command", "ssl_protocols"):
        return []
    lines = _Lines(text)
    statements = _nginx_statements(text)
    include = next((lines.line(o) for o, w in statements if w[0] == "include" and not _stock_include(w)), None)
    note = f" (the `include` at line {include} is not followed)" if include else ""
    out: list[_Setting] = []
    for offset, words in statements:
        name, args = words[0], words[1:]
        if name not in ("ssl_ecdh_curve", "ssl_conf_command", "ssl_protocols"):
            continue
        line = lines.line(offset)
        written = _shown(" ".join(words)) + ";"
        if name == "ssl_ecdh_curve" and len(args) == 1:
            groups = parse_group_list(args[0])
            out.append(_Setting(rel, line, "nginx", name, args[0], "TLS", written, groups=groups.groups,
                                verdict=_group_verdict(groups, _OPENSSL_DEFAULT), note=note))
        elif name == "ssl_conf_command" and len(args) == 2 and _conf_command(args[0]) in ("groups", "curves"):
            groups = parse_group_list(args[1])
            out.append(_Setting(rel, line, "nginx", f"{name} {args[0]}", args[1], "TLS", written,
                                groups=groups.groups, verdict=_group_verdict(groups, _OPENSSL_DEFAULT), note=note))
        elif name == "ssl_conf_command" and len(args) == 2 and _conf_command(args[0]) == "maxprotocol":
            verdict = _cap_verdict(args[1]) if args[1].lower() in _OPENSSL_CAPS else None
            out.append(_Setting(rel, line, "nginx", f"{name} {args[0]}", args[1], "TLS", written,
                                max_version=args[1], verdict=verdict, note=note))
        elif name == "ssl_protocols" and args:
            lowered = {a.lower() for a in args}
            verdict = None
            if lowered <= _NGINX_PROTOCOLS and "tlsv1.3" not in lowered:
                verdict = f"leaves TLSv1.3 out, {_TLS13}"
            out.append(_Setting(rel, line, "nginx", name, " ".join(args), "TLS", written,
                                max_version=max(args, key=_version_rank),
                                verdict=verdict, note=note))
    return out


# ---- OpenSSL config -----------------------------------------------------------------------------


def _openssl_lines(text: str) -> tuple[dict[str, list[tuple[str, str, int]]], list[int]]:
    """Each section's `name = value` pairs in order, and the `.include` lines."""
    sections: dict[str, list[tuple[str, str, int]]] = {"": []}
    includes: list[int] = []
    current = ""
    pending: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending.append(stripped[:-1])
            continue
        pending.append(raw)
        line = "".join(pending)
        pending = []
        hash_at = line.find("#")
        if hash_at >= 0:
            line = line[:hash_at]
        line = line.strip()
        if not line:
            continue
        if line.startswith("["):
            current = line[1:].split("]", 1)[0].strip()
            sections.setdefault(current, [])
        elif line.startswith(".include"):
            includes.append(start)
        elif "=" in line and not line.startswith("."):
            key, value = line.split("=", 1)
            sections.setdefault(current, []).append((key.strip(), _unquote(value.strip()), start))
    return sections, includes


def _last(entries: list[tuple[str, str, int]], key: str) -> str | None:
    found = None
    for name, value, _line in entries:
        if name == key:
            found = value
    return found


def _openssl(rel: str, text: str) -> list[_Setting]:
    if not _has(text.lower(), "groups", "curves", "maxprotocol"):
        return []
    sections, includes = _openssl_lines(text)
    init = _last(sections[""], "openssl_conf")
    if init is not None:
        ssl_name = _last(sections.get(init, []), "ssl_conf")
        targets = [value for _key, value, _line in sections.get(ssl_name, [])] if ssl_name else []
    else:
        targets = sorted(name for name in sections if "system_default" in name.lower())
    note = f" (the `.include` at line {includes[0]} is not followed)" if includes else ""
    out: list[_Setting] = []
    for name in dict.fromkeys(targets):
        last_groups: tuple[str, str, int] | None = None
        last_cap: tuple[str, str, int] | None = None
        for key, value, line in sections.get(name, []):
            command = _conf_command(key)
            if command in ("groups", "curves"):
                last_groups = (key, value, line)
            elif command == "maxprotocol" and not value.lower().startswith("dtls"):
                last_cap = (key, value, line)
        context = f"in [{_shown(name)}]"
        if last_groups is not None:
            key, value, line = last_groups
            groups = parse_group_list(value)
            out.append(_Setting(rel, line, "OpenSSL config", key, value, "TLS", _shown(f"{key} = {value}"),
                                context, groups=groups.groups, verdict=_group_verdict(groups, _OPENSSL_DEFAULT),
                                note=note))
        if last_cap is not None:
            key, value, line = last_cap
            verdict = _cap_verdict(value) if value.lower() in _OPENSSL_CAPS else None
            out.append(_Setting(rel, line, "OpenSSL config", key, value, "TLS", _shown(f"{key} = {value}"),
                                context, max_version=value, verdict=verdict, note=note))
    return out


# ---- HAProxy ------------------------------------------------------------------------------------

_HAPROXY_WORD_RE = re.compile(r"\"[^\"]*\"?|'[^']*'?|#|[^\s\"'#]+")
_HAPROXY_CAPS = {"sslv3": "SSLv3", "tlsv1.0": "TLSv1.0", "tlsv1.1": "TLSv1.1", "tlsv1.2": "TLSv1.2"}
_HAPROXY_FORCE = {"force-sslv3": "SSLv3", "force-tlsv10": "TLSv1.0", "force-tlsv11": "TLSv1.1",
                  "force-tlsv12": "TLSv1.2"}


def _haproxy_words(line: str) -> list[str]:
    words: list[str] = []
    for word in _HAPROXY_WORD_RE.findall(line):
        if word == "#":
            break
        words.append(_unquote(word))
    return words


def _haproxy_options(rel: str, line: int, context: str, options: list[str]) -> list[_Setting]:
    out: list[_Setting] = []
    for i, option in enumerate(options):
        value = options[i + 1] if i + 1 < len(options) else ""
        written = _shown(f"{option} {value}")
        if option in ("curves", "ecdhe") and value:
            groups = parse_group_list(value)
            out.append(_Setting(rel, line, "HAProxy", option, value, "TLS", written, context, groups=groups.groups,
                                verdict=_group_verdict(groups, _OPENSSL_DEFAULT)))
        elif option == "ssl-max-ver" and value:
            cap = _HAPROXY_CAPS.get(value.lower())
            out.append(_Setting(rel, line, "HAProxy", option, value, "TLS", written, context, max_version=value,
                                verdict=_cap_verdict(cap) if cap else None))
        elif option == "no-tlsv13":
            out.append(_Setting(rel, line, "HAProxy", option, "", "TLS", option, context, max_version="TLSv1.2",
                                verdict=f"turns TLSv1.3 off, {_TLS13}"))
        elif option in _HAPROXY_FORCE:
            cap = _HAPROXY_FORCE[option]
            out.append(_Setting(rel, line, "HAProxy", option, "", "TLS", option, context, max_version=cap,
                                verdict=f"forces {cap} alone, {_TLS13}"))
    return out


def _haproxy(rel: str, text: str) -> list[_Setting]:
    if not _has(text, "curves", "ecdhe", "ssl-max-ver", "no-tlsv13", "force-"):
        return []
    out: list[_Setting] = []
    for number, raw in enumerate(text.splitlines(), 1):
        words = _haproxy_words(raw)
        if not words:
            continue
        keyword = words[0]
        if keyword == "ssl-default-bind-curves" and len(words) >= 2:
            groups = parse_group_list(words[1])
            out.append(_Setting(rel, number, "HAProxy", keyword, words[1], "TLS", _shown(f"{keyword} {words[1]}"),
                                groups=groups.groups, verdict=_group_verdict(groups, _OPENSSL_DEFAULT)))
        elif keyword == "ssl-default-bind-options":
            out.extend(_haproxy_options(rel, number, "in `ssl-default-bind-options`", words[1:]))
        elif keyword == "bind":
            out.extend(_haproxy_options(rel, number, "on a `bind` line", words[2:]))
    return out


# ---- Caddyfile ----------------------------------------------------------------------------------

_CADDY_WORD_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"?|`[^`]*`?|\S+")


def _caddy_words(line: str) -> list[str]:
    words: list[str] = []
    for word in _CADDY_WORD_RE.findall(line):
        if word.startswith("#"):
            break
        words.append(word[1:-1] if len(word) >= 2 and word[0] == word[-1] == "`" else _unquote(word))
    return words


def _caddyfile(rel: str, text: str) -> list[_Setting]:
    if not _has(text, "curves", "protocols"):
        return []
    out: list[_Setting] = []
    stack: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        words = _caddy_words(raw)
        if not words:
            continue
        if words[0] == "}":
            if stack:
                stack.pop()
            continue
        opens = words[-1] == "{"
        args = words[1:-1] if opens else words[1:]
        if stack and stack[-1] == "tls":
            written = _shown(" ".join([words[0], *args]))
            if words[0] == "curves" and args:
                groups = parse_group_list(" ".join(args))
                out.append(_Setting(rel, number, "Caddy", "curves", " ".join(args), "TLS", written,
                                    "in a `tls` block", groups=groups.groups,
                                    verdict=_group_verdict(groups, _CADDY_DEFAULT)))
            elif words[0] == "protocols" and len(args) == 2:
                verdict = _cap_verdict("TLS 1.2") if args[1] == "tls1.2" else None
                out.append(_Setting(rel, number, "Caddy", "protocols", " ".join(args), "TLS", written,
                                    "in a `tls` block", max_version=args[1], verdict=verdict))
        if opens:
            stack.append(words[0] if len(words) > 1 else "")
    return out


# ---- structured files: Envoy, Traefik, Caddy JSON ------------------------------------------------

_FLOW_LIST_RE = re.compile(
    r"(?<![\w.-])[\"']?(?P<key>ecdh_curves|ecdhCurves|curvePreferences)[\"']?\s*[:=]\s*\[(?P<items>[^\[\]]*)\]"
)
_CADDY_CURVES_RE = re.compile(r"\"curves\"\s*:\s*\[(?P<items>[^\[\]]*)\]")
_SCALAR_RE = re.compile(
    r"(?<![\w.-])[\"']?(?P<key>tls_maximum_protocol_version|tlsMaximumProtocolVersion|maxVersion|protocol_max"
    r"|(?:envoy\.reloadable_features\.)?pqc_default_ecdh_curves)[\"']?[ \t]*[:=][ \t]*[\"']?(?P<value>[\w.]+)"
)
_STRUCTURED_KEYS = ("ecdh_curves", "ecdhCurves", "curvePreferences", "tls_maximum_protocol_version",
                    "tlsMaximumProtocolVersion", "maxVersion", "pqc_default_ecdh_curves", "tls_connection_policies")
_LIST_KEYS = {"ecdh_curves": "Envoy", "ecdhCurves": "Envoy", "curvePreferences": "Traefik"}
_ENVOY_CAPS = {"TLSv1_0": "TLS 1.0", "TLSv1_1": "TLS 1.1", "TLSv1_2": "TLS 1.2"}
_TRAEFIK_CAPS = {"VersionTLS10": "TLS 1.0", "VersionTLS11": "TLS 1.1", "VersionTLS12": "TLS 1.2"}
_COMMENT_RE = re.compile(r"#[^\n]*")
_ITEM_SPLIT_RE = re.compile(r"[,\s]+")


def _list_items(items: str) -> list[str]:
    return [_unquote(item) for item in _ITEM_SPLIT_RE.split(items) if item]


def _list_setting(rel: str, line: int, key: str, items: list[str], sep: str) -> _Setting:
    product = _LIST_KEYS[key]
    value = " ".join(items)
    groups = parse_group_list(value)
    default = _ENVOY_DEFAULT if product == "Envoy" else _GO_DEFAULT
    written = _shown(f"{key}{sep}[{', '.join(items)}]")
    return _Setting(rel, line, product, key, value, "TLS", written, groups=groups.groups,
                    verdict=_group_verdict(groups, default))


def _block_list(lines: list[str], index: int, indent: int) -> tuple[list[str], int]:
    """The `- item` lines under a YAML key at `indent`, and the index after them."""
    items: list[str] = []
    while index < len(lines):
        raw = lines[index]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if len(raw) - len(stripped) < indent or not stripped.startswith("-"):
            break
        items.append(_unquote(stripped[1:].split(" #", 1)[0].strip()))
        index += 1
    return items, index


def _yaml_block_lists(rel: str, text: str) -> list[_Setting]:
    """`ecdh_curves`, `ecdhCurves` and `curvePreferences` written as YAML block sequences."""
    out: list[_Setting] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        index += 1
        stripped = raw.lstrip(" ")
        if stripped.startswith("- "):
            stripped = stripped[2:].lstrip(" ")
        indent = len(raw) - len(stripped)
        colon = stripped.find(":")
        if colon <= 0:
            continue
        key = _unquote(stripped[:colon].strip())
        rest = stripped[colon + 1:].strip()
        if key not in _LIST_KEYS or (rest and not rest.startswith("#")):
            continue
        key_line = index
        items, index = _block_list(lines, index, indent)
        if items:
            out.append(_list_setting(rel, key_line, key, items, ": "))
    return out


def _scalar_setting(rel: str, line: int, key: str, value: str, sep: str, caddy: bool) -> _Setting | None:
    written = _shown(f"{key}{sep}{value}")
    if key in ("tls_maximum_protocol_version", "tlsMaximumProtocolVersion"):
        cap = _ENVOY_CAPS.get(value)
        return _Setting(rel, line, "Envoy", key, value, "TLS", written, max_version=value,
                        verdict=_cap_verdict(cap) if cap else None)
    if key == "maxVersion" and value.startswith("VersionTLS"):
        cap = _TRAEFIK_CAPS.get(value)
        return _Setting(rel, line, "Traefik", key, value, "TLS", written, max_version=value,
                        verdict=_cap_verdict(cap) if cap else None)
    if key == "protocol_max" and caddy:
        return _Setting(rel, line, "Caddy", key, value, "TLS", written, max_version=value,
                        verdict=_cap_verdict("TLS 1.2") if value == "tls1.2" else None)
    if key.endswith("pqc_default_ecdh_curves"):
        verdict = None
        if value.lower() == "false":
            verdict = ("takes X25519MLKEM768 back out of the default ECDH curves Envoy 1.40 added it to, for "
                       "every TLS context that sets no `ecdh_curves` of its own")
        return _Setting(rel, line, "Envoy", key, value, "TLS", written, verdict=verdict)
    return None


def _structured(rel: str, text: str, suffix: str) -> list[_Setting]:
    if not _has(text, *_STRUCTURED_KEYS):
        return []
    lines = _Lines(text)
    sep = " = " if suffix == ".toml" else ": "
    caddy = suffix == ".json" and linear_find(text, "tls_connection_policies") >= 0
    out: list[_Setting] = []
    for match in _FLOW_LIST_RE.finditer(text):
        items = match.group("items") if suffix == ".json" else _COMMENT_RE.sub(" ", match.group("items"))
        out.append(_list_setting(rel, lines.line(match.start("key")), match.group("key"), _list_items(items), sep))
    if caddy:
        for match in _CADDY_CURVES_RE.finditer(text):
            items = _list_items(match.group("items"))
            groups = parse_group_list(" ".join(items))
            out.append(_Setting(rel, lines.line(match.start()), "Caddy", "curves", " ".join(items), "TLS",
                                _shown(f"curves: [{', '.join(items)}]"), "in `tls_connection_policies`",
                                groups=groups.groups, verdict=_group_verdict(groups, _CADDY_DEFAULT)))
    for match in _SCALAR_RE.finditer(text):
        setting = _scalar_setting(rel, lines.line(match.start("key")), match.group("key"), match.group("value"),
                                  sep, caddy)
        if setting is not None:
            out.append(setting)
    if suffix in (".yaml", ".yml"):
        out.extend(_yaml_block_lists(rel, text))
    return out


# ---- OpenSSH ------------------------------------------------------------------------------------

_SSH_KEYWORD_RE = re.compile(r"[^\s=]*")
_SSH_WORD_RE = re.compile(r"\"[^\"]*\"?|[^\s\"]+")


def _ssh_words(raw: str) -> list[str]:
    """A config line as OpenSSH splits it: keyword, then arguments after spaces or one `=`."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return []
    found = _SSH_KEYWORD_RE.match(line)
    keyword = found.group(0) if found else ""
    rest = line[len(keyword):].lstrip()
    if rest.startswith("="):
        rest = rest[1:].lstrip()
    words = [keyword]
    for word in _SSH_WORD_RE.findall(rest):
        if word.startswith("#"):
            break
        words.append(_unquote(word))
    return words


_STARS_RE = re.compile(r"\*+")
_LITERAL_RUN_RE = re.compile(r"[^*?]+")


def _positions(name: str) -> dict[str, int]:
    """For each character of `name`, a bitmask of the positions holding it."""
    masks: dict[str, int] = {}
    for i, char in enumerate(name):
        masks[char] = masks.get(char, 0) | (1 << i)
    return masks


_PQ_POSITIONS = {name: _positions(name) for name in _PQ_DEFAULTS}


def _glob(name: str, pattern: str, runs: list[str]) -> bool:
    """Whether OpenSSH's `*` and `?` wildcards in `pattern` match all of `name` (match_pattern).

    `pattern` has its runs of `*` collapsed and `runs` holds its literal runs, both done once
    per entry by the caller. A pattern with more literal characters than the name cannot
    match, so what is walked is at most about twice the name's length, whatever the file
    holds. Each literal run must appear in the name in order, which `str.find` rejects at C
    speed; what passes is walked once over a bitmask of the name positions it can have
    reached, one integer operation per pattern character, never a pattern compiled per entry.
    """
    if len(pattern) - pattern.count("*") > len(name):
        return False
    at = 0
    for run in runs:
        found = name.find(run, at)
        if found < 0:
            return False
        at = found + len(run)
    masks = _PQ_POSITIONS.get(name) or _positions(name)
    full = (1 << (len(name) + 1)) - 1
    reached = 1
    for char in pattern:
        if char == "*":
            reached = full & ~((reached & -reached) - 1)
        elif char == "?":
            reached = (reached << 1) & full
        else:
            reached = ((reached & masks.get(char, 0)) << 1) & full
        if not reached:
            return False
    return bool(reached >> len(name) & 1)


def _known(names: list[str]) -> tuple[str, ...]:
    """The method names OpenSSH and this module know, once each, in order."""
    return tuple(dict.fromkeys(n for n in names if n in _SSH_KNOWN))


def _kex_verdict(value: str) -> tuple[tuple[str, ...], str | None]:
    """The methods a `KexAlgorithms` value names, and the evidence when it leaves no PQ method."""
    if value[:1] in ("+", "^"):
        return _known(value[1:].split(",")), None
    if value[:1] == "-":
        standing = _PQ_DEFAULTS
        for entry in value[1:].split(","):
            if "*" not in entry and "?" not in entry:
                standing = tuple(name for name in standing if name != entry)
            else:
                pattern = _STARS_RE.sub("*", entry) if "**" in entry else entry
                runs = _LITERAL_RUN_RE.findall(pattern)
                standing = tuple(name for name in standing if not _glob(name, pattern, runs))
            if not standing:
                return (), ("removes every post-quantum method from OpenSSH's default list, which since 10.0 "
                            "starts with mlkem768x25519-sha256")
        return (), None
    names = [n for n in value.split(",") if n]
    known = _known(names)
    if not names or len(known) < len(set(names)) or any(n in SSH_KEX_POST_QUANTUM for n in known):
        return known, None
    shown = _shown(", ".join(n for n in known if n not in SSH_KEX_SIGNALS))
    return known, (f"names only classical methods ({shown}): a list without `+` or `^` replaces OpenSSH's "
                   "default, which since 10.0 starts with mlkem768x25519-sha256, so it removes every "
                   "post-quantum method")


def _ssh(rel: str, text: str, server: bool) -> list[_Setting]:
    if not _has(text.lower(), "kexalgorithms", "warnweakcrypto"):
        return []
    product = "sshd" if server else "ssh"
    out: list[_Setting] = []
    include: int | None = None
    in_block = catch_all = catch_all_set = global_set = scope_set = False
    block = ""
    for number, raw in enumerate(text.splitlines(), 1):
        words = _ssh_words(raw)
        if not words:
            continue
        keyword = words[0].lower()
        if keyword in ("host", "match"):
            in_block, scope_set, block = True, False, _shown(" ".join(words))
            args = [w.lower() for w in words[1:]]
            catch_all = args == (["*"] if keyword == "host" else ["all"])
            continue
        if keyword == "include":
            include = number if include is None else include
            continue
        written = _shown(" ".join(words))
        context = f"under `{block}`" if in_block else ""
        if keyword == "warnweakcrypto" and len(words) == 2:
            out.append(_Setting(rel, number, product, words[0], words[1], "SSH", written, context))
            continue
        # sshd refuses KexAlgorithms inside a Match block; the first value a scope obtains wins.
        if keyword != "kexalgorithms" or len(words) != 2 or (server and in_block):
            continue
        if global_set or scope_set or (in_block and catch_all_set):
            continue
        scope_set = True
        global_set = global_set or not in_block
        catch_all_set = catch_all_set or (in_block and catch_all)
        names, verdict = _kex_verdict(words[1])
        note = f" (the Include at line {include}, read first, is not followed)" if include else ""
        out.append(_Setting(rel, number, product, words[0], words[1], "SSH", written, context, kex=names,
                            verdict=verdict, note=note))
    return out


# ---- the walk -----------------------------------------------------------------------------------

_NGINX_DIRS = frozenset({"nginx", "sites-available", "sites-enabled", "conf.d", "http.d", "stream.d"})
_STRUCTURED = frozenset({".yaml", ".yml", ".json", ".toml"})


def _ssh_kind(rel_path: Path) -> bool | None:
    """True for a server config, False for a client config, None for neither."""
    name = rel_path.name.lower()
    parent = rel_path.parent.name.lower()
    if name.startswith("sshd_config") or parent == "sshd_config.d":
        return True
    if name.startswith("ssh_config") or parent == "ssh_config.d" or (name == "config" and parent == ".ssh"):
        return False
    return None


def _readers(rel_path: Path) -> tuple[bool | None, bool, bool, bool, bool, bool]:
    """Which readers a file gets: (ssh kind, nginx, openssl, haproxy, caddyfile, structured)."""
    name = rel_path.name.lower()
    suffix = rel_path.suffix.lower()
    return (
        _ssh_kind(rel_path),
        suffix == ".conf" or ".conf." in name or "nginx" in name or rel_path.parent.name.lower() in _NGINX_DIRS,
        suffix == ".cnf" or name.startswith("openssl"),
        suffix == ".cfg" or name.startswith("haproxy"),
        name.startswith("caddyfile") or suffix in (".caddyfile", ".caddy"),
        suffix in _STRUCTURED,
    )


def _read_file(rel_path: Path, text: str) -> list[_Setting]:
    rel = rel_path.as_posix()
    ssh, nginx, openssl, haproxy, caddyfile, structured = _readers(rel_path)
    out: list[_Setting] = []
    if ssh is not None:
        out.extend(_ssh(rel, text, ssh))
    if nginx:
        out.extend(_nginx(rel, text))
    if openssl:
        out.extend(_openssl(rel, text))
    if haproxy:
        out.extend(_haproxy(rel, text))
    if caddyfile:
        out.extend(_caddyfile(rel, text))
    if structured:
        out.extend(_structured(rel, text, rel_path.suffix.lower()))
    return out


def _collect(project_root: Path) -> tuple[list[_Setting], set[str]]:
    """Every explicit setting the readers parsed, sorted, and the files they found one in."""
    settings: list[_Setting] = []
    scanned: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel_path = path.relative_to(project_root)
            ssh, *others = _readers(rel_path)
            if ssh is None and not any(others):
                continue
            try:
                text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            except OSError:
                continue
            found = _read_file(rel_path, text)
            if found:
                scanned.add(rel_path.as_posix())
                settings.extend(found)
    settings.sort(key=lambda s: (s.rel, s.line, s.setting, s.value))
    return settings, scanned


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report TLS and SSH config settings that leave no post-quantum key exchange.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    settings, scanned = _collect(project_root)
    findings: list[Finding] = []
    for s in settings:
        if s.verdict is None:
            continue
        where = f" {s.context}" if s.context else ""
        evidence = f"{s.product} `{s.written}`{where} {s.verdict}{s.note}"
        findings.append(make_finding(SSH_RULE if s.protocol == "SSH" else TLS_RULE, s.rel, evidence, s.line))
    return findings, scanned


#: A protocol cap as written, by any product's spelling, to its version number.
_VERSIONS = {
    "sslv2": "2.0", "sslv3": "3.0", "tlsv1": "1.0", "tlsv1.0": "1.0", "tlsv1.1": "1.1", "tlsv1.2": "1.2",
    "tlsv1.3": "1.3", "tlsv1_0": "1.0", "tlsv1_1": "1.1", "tlsv1_2": "1.2", "tlsv1_3": "1.3",
    "versiontls10": "1.0", "versiontls11": "1.1", "versiontls12": "1.2", "versiontls13": "1.3",
    "tls1.2": "1.2", "tls1.3": "1.3",
}
_ORDER = ("2.0", "3.0", "1.0", "1.1", "1.2", "1.3")


def _version_rank(token: str) -> int:
    version = _VERSIONS.get(token.lower())
    return _ORDER.index(version) if version else -1


def _assets_for(s: _Setting) -> list[CryptoAsset]:
    """CBOM assets for one setting, as CBOM-CONVENTIONS.md lays them out.

    The protocol asset keeps its properties in a fixed order rather than sorted, so its repeated
    `tlsGroup` entries stay in the list's preference order. The value goes under `settingValue`:
    the emitter drops any property named `value`.
    """
    props = [("symbol", s.setting), ("product", s.product), ("settingValue", _shown(s.value))]
    if s.context:
        props.append(("context", s.context))
    version = _VERSIONS.get((s.max_version or "").lower())
    if version is not None:
        props.append(("protocolVersion", version))
    props.extend(("tlsGroup", group.name) for group in dict.fromkeys(s.groups))
    out = [CryptoAsset("protocol", s.protocol, s.rel, s.line, _SOURCE, properties=tuple(props))]
    for group in dict.fromkeys(s.groups):
        out.append(CryptoAsset("algorithm", group.name, s.rel, s.line, _SOURCE, properties=(("symbol", s.setting),)))
    for method in dict.fromkeys(s.kex):
        if method in SSH_KEX_SIGNALS:
            continue
        out.append(CryptoAsset(
            "algorithm", method, s.rel, s.line, _SOURCE,
            properties=(("symbol", s.setting), ("postQuantum", str(method in SSH_KEX_POST_QUANTUM).lower())),
        ))
    return out


def crypto_assets(project_root: Path) -> list[CryptoAsset]:
    """The TLS and SSH settings this module parses, as CBOM assets, from the same parse `scan` uses.

    Each explicit setting is one `protocol` asset (`TLS` or `SSH`) whose properties name the
    directive (`symbol`), the product, the value as written, where it sits, the highest version it
    allows (`protocolVersion`) and the groups it names in order (`tlsGroup`); each TLS group it names
    is an `algorithm` asset named for the group with no algorithm (the CBOM resolves it with
    `tls_group`), and each SSH key-exchange method it names is one too. Settings that do not fire
    are included, `WarnWeakCrypto` among them: the CBOM is an inventory, not a list of findings.
    """
    settings, _scanned = _collect(project_root)
    assets = [asset for s in settings for asset in _assets_for(s)]
    return sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.asset_type, a.properties))
