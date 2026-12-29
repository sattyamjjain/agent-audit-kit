from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from agent_audit_kit import surfaces
from agent_audit_kit.discovery import GOOSE_YAML_CONFIGS, MCP_SERVER_CONFIGS
from agent_audit_kit.models import Finding
from agent_audit_kit.redaction import is_secret_name, is_secret_option, shown_arg
from agent_audit_kit.scanners._helpers import (
    find_line_number,
    host_ip,
    in_skip_dir,
    is_loopback_url,
    make_finding,
    shown_path,
    strip_vscode_variables,
    url_hosts,
    wildcard_dns_ip,
    zcode_workspace_configs,
)
from agent_audit_kit.scanners._launchers import (
    Launched,
    invocation_packages,
    launch_evidence,
    pin_problem,
    py_spec,
)
from agent_audit_kit.scanners._mcp_dialects import (
    CLIENT,
    McpFile,
    ServerMap,
    bare_reference,
    launch_spot,
    load,
)
from agent_audit_kit.scanners.secret_exposure import fallback_evidence, key_fallback, reads_as_key

# Patterns for secret-like keys in MCP server env blocks. `AWS_` is not one: on the
# real-configs study (benchmarks/neutral/real_configs/RESULTS.md) twelve of AAK-MCP-003's
# 17 false positives were `AWS_REGION` and `AWS_PROFILE`, which only that arm matched,
# and every AWS credential variable names a secret word (`AWS_SECRET_ACCESS_KEY`,
# `AWS_SESSION_TOKEN`, `AWS_SECURITY_TOKEN`).
SECRET_KEY_PATTERNS = re.compile(
    r"(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|API_KEY|ANTHROPIC|OPENAI)", re.IGNORECASE
)

# Shell metacharacters indicating shell expansion risk
SHELL_METACHARACTERS = re.compile(r"[|;&`$()]")
SHELL_WRAPPERS = ("sh -c", "bash -c", "cmd /c", "cmd.exe /c")

# npx-like package fetchers: AAK-MCP-005 reports a server whose command is one,
# and AAK-MCP-007 judges the specs it fetches. `dnx` is .NET 10's NuGet tool
# launcher (`dnx Pkg@1.2.3 --yes`), read through `_launchers` as AAK-SUPPLY-001 reads it.
PACKAGE_FETCHERS = ("npx", "uvx", "bunx", "pnpx", "dnx")
# A PyPI requirement as uvx reads it: a name, optional extras, then nothing, or a
# version clause, uv's `@version`, a marker or a parenthesised specifier.
_PY_SPEC_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\]\s*)?(?:$|[=<>!~@;(])")

# Well-known binaries that are acceptable without absolute paths. `dotnet` is the
# .NET SDK's driver and `dnx` the NuGet tool launcher the SDK ships from .NET 10,
# each found through PATH as `node` and `npx` are.
KNOWN_BINARIES = frozenset({
    "node", "python", "python3", "npx", "uvx", "bunx", "pnpx",
    "docker", "deno", "bun", "cargo", "go", "java", "ruby", "dotnet", "dnx",
})

# A Windows absolute path: a drive (`C:\`, `C:/`) or a UNC share (`\\server\share`).
# Windows users commit these configs too, and they read the same on every OS.
_WINDOWS_ABSOLUTE_RE = re.compile(r"[A-Za-z]:[\\/]|\\\\")
# What Windows appends to a program name it finds on PATH; `node.exe` is `node`.
_WINDOWS_PROGRAM_SUFFIXES = (".exe", ".cmd", ".bat")
# AAK-MCP-010: an argument that is a filesystem or home root, as a whole. The
# Windows spellings: a drive root, and the profile or home drive as cmd.exe and
# VS Code (`${env:...}`) name them.
_POSIX_ROOT_ARGS = frozenset({"/", "~", "/home", "/Users", "/etc", "/var", "$HOME"})
_WINDOWS_ROOT_ARG_RE = re.compile(r"[A-Za-z]:[\\/]|(?i:%USERPROFILE%|%HOMEDRIVE%[\\/]?|\$\{env:USERPROFILE\})")


def _is_absolute_command(program: str) -> bool:
    """Whether a server's program is an absolute path, POSIX or Windows."""
    return program.startswith("/") or bool(_WINDOWS_ABSOLUTE_RE.match(program))


def _is_known_binary(program: str) -> bool:
    """Whether `program` is one of `KNOWN_BINARIES`, also with a Windows suffix
    (`node.exe`, `npx.cmd`), which Windows compares without regard to case."""
    if program in KNOWN_BINARIES:
        return True
    lowered = program.lower()
    for suffix in _WINDOWS_PROGRAM_SUFFIXES:
        if lowered.endswith(suffix):
            return lowered[: -len(suffix)] in KNOWN_BINARIES
    return False


def _is_path_argument(arg: str) -> bool:
    """Whether a launcher argument is a local path rather than a package (AAK-MCP-007)."""
    return arg.startswith(("/", "./", "../", ".\\", "..\\")) or bool(_WINDOWS_ABSOLUTE_RE.match(arg))


def _launch_argv(command: str, args: object) -> list[str]:
    """The argv a launcher receives: the words of `command`, then `args`.

    The inline form (`"command": "npx -y pkg"`) carries the package in
    `command`, so reading `args` alone would take the server's first argument
    for it. Numbers are kept as words, as AAK-SUPPLY-001 keeps them, so both
    rules read the same argv and name the same spec.
    """
    argv = command.split()
    if isinstance(args, list):
        argv += [str(a) for a in args
                 if isinstance(a, (str, int, float)) and not isinstance(a, bool)]
    return argv


def _unpinned_spec(cmd_bin: str, launched: Launched) -> str | None:
    """Why a package spec a launcher fetches has no version pin, or None (AAK-MCP-007).

    uvx takes PyPI specs, which pin with `==`, so they are judged as
    AAK-SUPPLY-001 judges them: an exact version (`pkg==1.2.3`, uv's
    `pkg@1.2.3`) or a commit is a pin, a range (`pkg>=1.0`), a tag
    (`pkg@latest`) or no version is not. dnx takes a NuGet id, also judged as
    AAK-SUPPLY-001 judges it (`pin_problem`): `Pkg@1.2.3`, `Pkg@[1.2.3]` and
    `--version 1.2.3` pin one release, while a range, a floating version and no
    version do not. The npm launchers keep the `@` test, under which any
    suffix, `@latest` included, counts as a pin.
    """
    spec = launched.spec
    if not spec or _is_path_argument(spec):
        return None
    if launched.ecosystem == "nuget":
        return pin_problem(launched)
    if cmd_bin == "uvx":
        problem = pin_problem(Launched("py", spec, "uvx"))
        # A spec that is no PyPI requirement at all (`Jira AI bot`) names no
        # version, so "floating tag `AI bot`" would mislead.
        if problem is not None and py_spec(spec).kind == "registry" and not _PY_SPEC_RE.match(spec):
            return "no version pin"
        return problem
    if "@" not in spec:
        return "no version pin"
    # A scoped name carries an `@` of its own: `@org/pkg` has no version,
    # `@org/pkg@1.0.0` has one.
    if spec.startswith("@"):
        parts = spec.split("@")
        if len(parts) < 3 or not parts[2]:
            return "no version pin"
    return None


def _grants_a_root(arg: str) -> bool:
    """Whether a server argument is a filesystem or home root as a whole (AAK-MCP-010)."""
    return arg in _POSIX_ROOT_ARGS or bool(_WINDOWS_ROOT_ARG_RE.fullmatch(arg))

# Internal / localhost patterns
INTERNAL_URL_PATTERNS = re.compile(
    r"(localhost|127\.0\.0\.1|0\.0\.0\.0|::1|10\.\d+\.\d+\.\d+|"
    r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|\.local\b)",
    re.IGNORECASE,
)
# The private ranges INTERNAL_URL_PATTERNS spells out, for a host read as an
# address (`_is_internal_url`).
_INTERNAL_NETWORKS = tuple(
    ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _is_internal_url(url: str) -> bool:
    """AAK-MCP-009's test: the URL names an RFC 1918 address or a `.local` host.

    The regex reads the URL's text, so it missed every other way a client reads
    one of those addresses: `http://10.1/`, `http://0xa.0.0.5/`,
    `http://167772165/`, `http://012.0.0.5/` and `http://%31%30.0.0.5/` all
    reach 10.0.0.x, and so does 10.0.0.5 written with ideographic full stops
    (U+3002), which Node maps to dots. Each host `url_hosts` reads is now
    tested as well, as an address or a `.local` name; the regex still answers
    first, so nothing it reported is lost. A wildcard-DNS name reads as the
    address it embeds (`10-0-0-5.nip.io`).
    """
    if INTERNAL_URL_PATTERNS.search(url):
        return True
    for host in url_hosts(url):
        address = host_ip(host)
        if address is None:
            address = wildcard_dns_ip(host)
        if address is None:
            if host.rstrip(".").endswith(".local"):
                return True
        elif address.version == 4 and any(address in net for net in _INTERNAL_NETWORKS):
            return True
    return False


# --- AAK-MCP-001 authentication-header recognition (#475) --------------------
# Header names historically recognized as auth. Kept NAME-only (value not
# inspected) for backward compatibility: a hardcoded literal in one of these is
# a secret-exposure concern (AAK-MCP-003 / AAK-SECRET-*), not "no authentication".
_KNOWN_AUTH_HEADERS = frozenset({"authorization", "bearer", "x-api-key", "api-key"})

# Headers that carry a *token* but are not authentication. `X-CSRF-Token` and
# `X-XSRF-Token` prove the request came from your own page, not that the caller
# is anyone in particular, so a server whose only header is one of these really
# is unauthenticated. Checked before the family below, which would otherwise
# swallow them via the `-token` suffix.
_NON_AUTH_TOKEN_HEADERS = re.compile(r"^x-(?:csrf|xsrf)-token$", re.IGNORECASE)

# Custom credential / access-control header family: vendor-prefixed secrets
# (X-<Vendor>-Key / -Token / -Secret, *-API-Key, *-API-Token, *-Access-Key), bare
# apikey / token header variants, and the x402 `X-PAYMENT` pay-to-access header
# (access control, not identity auth, but the endpoint is not openly reachable).
#
# #475 introduced this family for the `-key` suffix after two benign-slice false
# positives. The 2026-08-24 re-measurement produced two more from the same root
# cause one step out — `X-Velarion-Agent-Token` and `X-SignDocs-Client-Secret` —
# because that fix generalised exactly one suffix and stopped. The suffix
# alternation below is the generalisation it should have been.
#
# `-id` is deliberately NOT in the family. A bare `client_id` is a public
# identifier, not a credential; `X-SignDocs-Client-Id` is recognized only because
# its companion `X-SignDocs-Client-Secret` is. Adding `-id` would also swallow
# `X-Request-Id` / `X-Trace-Id` / `X-Correlation-Id`, which authenticate nothing.
#
# A third step out, 2026-10-12, on 190 real `.vscode/mcp.json` files: 8 servers
# that send a key under a name the family required hyphens for, or that carries
# no `x-` / `-api-key` affix, were reported "without authentication":
# `CONTEXT7_API_KEY` (underscores) and Azure API Management's
# `Ocp-Apim-Subscription-Key`. Any name ending in an API key spelling, and the
# `-subscription-key` suffix, now count, still only with a referenced value.
_CUSTOM_AUTH_HEADER_RE = re.compile(
    r"^(?:"
    # X-Nefesh-Key, X-Goog-Api-Key, X-Velarion-Agent-Token, X-SignDocs-Client-Secret
    r"x-[a-z0-9]+(?:-[a-z0-9]+)*-(?:key|token|secret)"
    r"|[a-z0-9-]+-api-key"               # *-api-key
    r"|[a-z0-9_-]*(?:api_key|apikey)"    # CONTEXT7_API_KEY, ServiceApiKey, apikey
    r"|[a-z0-9-]+-api-token"             # *-api-token
    r"|[a-z0-9-]+-access-key"            # *-access-key
    r"|[a-z0-9-]+-client-secret"         # OAuth client-credentials pair
    r"|[a-z0-9_-]+[-_]subscription[-_]key"  # Ocp-Apim-Subscription-Key
    r"|x-auth-token|x-access-token"
    r"|x-payment"                        # x402 pay-to-access gate
    r")$",
    re.IGNORECASE,
)

# A header VALUE that references a credential indirectly — env var, template, or
# an obvious placeholder — rather than baking a literal secret into the config.
# Only such a value counts as a genuine declared scheme for the custom family; a
# hardcoded literal in a custom auth header still trips AAK-MCP-001 because the
# credential is exposed in the config, so the endpoint is effectively unprotected.
#
# Each bracketed arm stops reading at the next opener of its own kind (`${`,
# `{{`, or a `<` that has something before its `>`), which reaches the same
# closer itself, so a value is a reference exactly when it was. With `[^}]*`
# and `[^>]+` every opener that has no closer rescanned to the end of the value:
# 200,000 characters of `{{` took 12.6 seconds, four times the
# 100,000-character time. Ending each read at the next opener makes it linear.
# Leaving the opener's first character out of the class (`[^{}]`, `[^<>]`) is
# also linear but matches less: `${a{b}` and `<<>` are references here and to
# `[^}]` and `[^>]`, and were not to it. AAK-MCP-003's literal check below
# reuses the same arms.
_REFERENCE_ARMS = (
    r"\$\{(?:(?!\$\{)[^}])*\}"     # ${VAR}
    r"|\{\{(?:(?!\{\{)[^}])*\}\}"  # {{VAR}}
    r"|<(?:(?!<[^>])[^>])+>"       # <your-key>
)
_PLACEHOLDER_ARMS = (
    r"your[_\- ]?\w*"     # YOUR_API_KEY, your-key
    r"|change[_\- ]?me|changeme|placeholder|redacted|dummy|\bexample\b|\bsample\b"
    r"|_here\b|x{4,}"
)
_CREDENTIAL_REF_RE = re.compile(
    _REFERENCE_ARMS
    + r"|\$[A-Za-z_]\w*"  # $VAR
    + r"|%[A-Za-z_]\w*%"  # %VAR%
    + "|" + _PLACEHOLDER_ARMS,
    re.IGNORECASE,
)


# --- AAK-MCP-003: is a literal under a secret-looking name a secret? -----------
# The key pattern (KEY, SECRET, TOKEN, ...) is wide on purpose, so it also
# names settings: on 190 real `.vscode/mcp.json` files the rule reported
# `AWS_DOCUMENTATION_PARTITION=aws`, `PROXMOX_TOKEN_NAME`, `ROBOTMCP_TOKENIZER`,
# `ROBOTMCP_MAX_INLINE_TOKENS`, and demo literals such as a password containing
# "password", as hardcoded secrets (HIGH). Its three true positives were 44 to
# 139 characters with no marker. A key that names a setting, a value too short to
# be a credential, a reference or placeholder, and a short demo string are not
# reported. A UUID is deliberately NOT exempt, although the measurement proposed
# it: no row needed it, and some services issue UUID API keys (Heroku's are).
_SETTING_KEY_RE = re.compile(r"(?:_NAME|_ID|_TOKENS)$|TOKENIZER", re.IGNORECASE)
_PLACEHOLDER_VALUE_RE = re.compile(_REFERENCE_ARMS + "|" + _PLACEHOLDER_ARMS, re.IGNORECASE)
_DEMO_MARKERS = ("test", "demo", "password", "1234", "abcd")
# The real-configs study's other false positives: `%GITHUB_TOKEN%`, a reference in
# Windows' syntax, and three key-file locations under `..._KEY_PATH`, `..._CREDENTIALS_PATH`
# and `..._KEY_FILE` names, one a `/FULL/PATH/TO/...` placeholder.
# A whole-value `%VAR%` is a reference; one inside a literal is part of a password. A
# location is a name ending in `_PATH`, `_FILE` or `_DIR` whose value starts as a path
# does (`/`, `~/`, `./`, `../`, a drive letter): the same key-shaped literal under that
# name, or a path under another name, is still reported.
_WHOLE_PERCENT_REFERENCE_RE = re.compile(r"%[A-Za-z_]\w*%")
_LOCATION_NAME_RE = re.compile(r"(?:_PATH|_FILE|_DIR)$", re.IGNORECASE)
_PATH_VALUE_RE = re.compile(r"(?:~|\.{1,2}|[A-Za-z]:)?[\\/]")


def _could_be_credential(key: str, value: str) -> bool:
    """Whether an env literal under a secret-looking `key` can be a credential.

    The demo markers apply only below 40 characters, so a long real key that
    happens to contain one (`sk_test_...`, a hash with `abcd` in it) still
    fires; the placeholder pattern is the header check's without its `$VAR`
    and `%VAR%` arms, because a literal password may well contain a `$` or `%`,
    so only a value that is wholly one `%VAR%` reference counts as one.
    """
    if _SETTING_KEY_RE.search(key):
        return False
    v = value.strip()
    if len(v) < 6 or _PLACEHOLDER_VALUE_RE.search(v) or _WHOLE_PERCENT_REFERENCE_RE.fullmatch(v):
        return False
    if _LOCATION_NAME_RE.search(key) and _PATH_VALUE_RE.match(v):
        return False
    return not (len(v) < 40 and any(m in v.lower() for m in _DEMO_MARKERS))


# --- AAK-MCP-003: a literal credential in a server's arguments or headers ------
# The `env` block was the only place read, so the same key after `--api-key` or in an
# `Authorization` header passed. Three argument shapes carry one: an option and the next
# argument (`--token`, `v`), one argument (`--api-key=v`, or docker's `-e NAME=v`), and a
# header (`--header`, then its name, a colon and the value, as mcp-remote takes it). The value has
# to read as a generated key (`reads_as_key`), a higher bar than an env literal's, because
# an option named `--key` or `--auth` also takes words, modes and file names.
_NAMED_ARG_RE = re.compile(r"-{0,2}([A-Za-z_][\w.-]{0,63})=")
_HEADER_ARG_RE = re.compile(r"([A-Za-z][\w-]{0,63}):\s*")
_AUTH_SCHEME_RE = re.compile(r"(?:bearer|basic|token|apikey|api-key)\s+", re.IGNORECASE)
# `YOUR` is a placeholder word; `__CONTEXT7_API_KEY__` and `N8N_API_KEY` say the same by
# naming the variable that belongs there.
_VARIABLE_NAME_RE = re.compile(r"_{0,4}[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+_{0,4}")


def _is_literal_credential(value: str) -> bool:
    """Whether an argument's or a header's value, its auth scheme dropped, is a key
    written out: `reads_as_key`, and neither a placeholder nor a variable's name."""
    v = value.strip()
    scheme = _AUTH_SCHEME_RE.match(v)
    if scheme is not None:
        v = v[scheme.end():]
    if not reads_as_key(v) or _PLACEHOLDER_VALUE_RE.search(v):
        return False
    return not (_VARIABLE_NAME_RE.fullmatch(v) and is_secret_name(v))


def _is_credential_header(name: str) -> bool:
    """A header name AAK-MCP-001 takes for authentication, `X-PAYMENT` (which pays for
    access and is no secret) and the CSRF headers left out."""
    lname = name.lower()
    if len(lname) > 64 or lname == "x-payment" or _NON_AUTH_TOKEN_HEADERS.match(lname):
        return False
    return lname in _KNOWN_AUTH_HEADERS or _CUSTOM_AUTH_HEADER_RE.match(lname) is not None


def _credential_args(args: Any) -> list[tuple[str, str]]:
    """`(what it follows, the argument it sits in)` for each literal credential in a
    server's `args`: an option's name, a variable's or a header's, never the value."""
    if not isinstance(args, list):
        return []
    found: list[tuple[str, str]] = []
    for i, arg in enumerate(args):
        if not isinstance(arg, str):
            continue
        named = _NAMED_ARG_RE.match(arg)
        if named is not None:
            if is_secret_name(named.group(1)) and _is_literal_credential(arg[named.end():]):
                found.append((named.group(1), arg))
            if named.group(1).lower() not in ("header", "h"):
                continue
        # A header in one argument, or after `--header=` in the same one.
        header = _HEADER_ARG_RE.match(arg, named.end() if named is not None else 0)
        if header is not None:
            if _is_credential_header(header.group(1)) and _is_literal_credential(arg[header.end():]):
                found.append((header.group(1), arg))
            continue
        previous = args[i - 1] if i else None
        if isinstance(previous, str) and is_secret_option(previous) and _is_literal_credential(arg):
            found.append((previous.lstrip("-"), arg))
    return found


def _credential_literals(server_name: str, server_cfg: dict[str, Any], file_path: str) -> list[tuple[Finding, str]]:
    """AAK-MCP-003 on a server's arguments and headers, each with the key its line is
    found by (`placed`): the argument itself, or the header's name in quotes."""
    found = [
        (_make_finding(
            "AAK-MCP-003", file_path, f"Server '{server_name}' argument {name} = (hardcoded value)",
        ), arg)
        for name, arg in _credential_args(server_cfg.get("args"))
    ]
    headers = server_cfg.get("headers")
    if isinstance(headers, dict):
        found.extend(
            (_make_finding(
                "AAK-MCP-003", file_path, f"Server '{server_name}' header {name} = (hardcoded value)",
            ), f'"{name}"')
            for name, value in headers.items()
            if isinstance(name, str) and isinstance(value, str)
            and _is_credential_header(name) and _is_literal_credential(value)
        )
    return found


def _is_credential_reference(value: str) -> bool:
    """True when a header value is empty or an env/template/placeholder reference
    (i.e. not a hardcoded literal secret baked into the config)."""
    v = (value or "").strip()
    if not v:
        return True
    return bool(_CREDENTIAL_REF_RE.search(v))


def _server_declares_auth(headers: Any) -> bool:
    """Whether a server's ``headers`` block declares an authentication or
    access-control scheme, so AAK-MCP-001 ("without authentication") should not
    fire. Recognizes the historical exact names (name-only) plus the custom
    credential-header family (value-aware — a hardcoded literal does not count)."""
    if not isinstance(headers, dict):
        return False
    for name, value in headers.items():
        lname = str(name).lower()
        if lname in _KNOWN_AUTH_HEADERS:
            return True
        if _NON_AUTH_TOKEN_HEADERS.match(lname):
            continue
        if _CUSTOM_AUTH_HEADER_RE.match(lname) and _is_credential_reference(str(value)):
            return True
    return False


# --- AAK-OAUTH-011: a fixed credential header on a server its config sets up OAuth for -----
# Claude Code's `.mcp.json` takes `"oauth": {"clientId": ..., "callbackPort": ...}` on an http
# entry (code.claude.com/docs/en/mcp, "Use pre-configured OAuth credentials"); Gemini CLI takes
# an `oauth` object with `enabled` and an `authProviderType` (docs/tools/mcp-server.md), and
# merges the config's `headers` into every request, setting `Authorization` from OAuth only once
# it holds a token (`createTransport` in packages/core/src/tools/mcp-client.ts).


def _sets_up_oauth(server_cfg: dict[str, Any]) -> bool:
    """Whether an entry sets up OAuth: an `oauth` object that is not empty and whose
    `enabled` is not `false`, or a Gemini CLI `authProviderType`."""
    oauth = server_cfg.get("oauth")
    if isinstance(oauth, dict) and oauth and oauth.get("enabled") is not False:
        return True
    provider = server_cfg.get("authProviderType")
    return isinstance(provider, str) and bool(provider.strip())


def _fixed_credential_headers(headers: Any) -> list[str]:
    """The credential headers AAK-MCP-001 recognises that carry a value, in file order.

    Unlike that rule, a literal and a reference both count: either is fixed for as long
    as the config (or the variable it names) is. `X-PAYMENT` pays for access and names
    no caller, so it is left out, as are the CSRF token headers."""
    if not isinstance(headers, dict):
        return []
    names: list[str] = []
    for name, value in headers.items():
        lname = str(name).lower()
        if not isinstance(value, str) or not value.strip():
            continue
        if lname in _KNOWN_AUTH_HEADERS or (
            lname != "x-payment"
            and not _NON_AUTH_TOKEN_HEADERS.match(lname)
            and _CUSTOM_AUTH_HEADER_RE.match(lname)
        ):
            names.append(str(name))
    return names


def _same_server_url(url: str) -> str:
    """A URL as two entries name one server: scheme and host lowercased, no fragment and
    no trailing slash on the path. A URL `urlsplit` refuses is compared as written."""
    text = url.strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return text
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, ""))


def _check_static_key_with_oauth(
    servers: dict[Any, Any], rel_path: str,
) -> list[tuple[Finding, object, str | None]]:
    """AAK-OAUTH-011 over one server map: an entry with a URL that sends a fixed credential
    header while it, or another entry of the map at the same URL, sets up OAuth. One
    finding per entry, on its first such header's line, naming that header and counting
    the rest, so a server with thousands of headers costs one short line of evidence."""
    remote: list[tuple[str, dict[str, Any], str]] = []
    oauth_at: dict[str, str] = {}
    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        url = _as_str(cfg.get("url", ""))
        if not url.strip():
            continue
        name, where = str(server_name), _same_server_url(url)
        remote.append((name, cfg, where))
        if _sets_up_oauth(cfg):
            oauth_at.setdefault(where, name)
    found: list[tuple[Finding, object, str | None]] = []
    for name, cfg, where in remote:
        headers = _fixed_credential_headers(cfg.get("headers"))
        if not headers:
            continue
        if _sets_up_oauth(cfg):
            why = "and the same entry sets up OAuth"
        elif where in oauth_at:
            why = f"and server '{oauth_at[where]}' at the same URL sets up OAuth"
        else:
            continue
        more = f" and {len(headers) - 1} other credential header(s)" if len(headers) > 1 else ""
        evidence = f"Server '{name}' sends a fixed value in the `{headers[0]}` header{more}, {why}"
        found.append((_make_finding("AAK-OAUTH-011", rel_path, evidence), f'"{headers[0]}"', name))
    return found

# Every client's MCP config at the project root (`discovery.MCP_SERVER_CONFIGS`,
# Gemini CLI's `.gemini/settings.json` and Claude Desktop's config among them),
# the list each root-anchored reader shares; the glob below adds the rest.
MCP_CONFIG_FILES = list(MCP_SERVER_CONFIGS)


def _find_mcp_configs(project_root: Path, include_user_config: bool = False) -> list[Path]:
    found: list[Path] = []
    for name in MCP_CONFIG_FILES:
        p = project_root / name
        if p.is_file():
            found.append(p)
    # Goose's YAML config, which `scan` parses as YAML. The peers that take this
    # list parse each file as JSON, which a YAML file fails, so they skip it.
    for name in GOOSE_YAML_CONFIGS:
        p = project_root / name
        if p.is_file() and p not in found:
            found.append(p)
    # Recursively search for any *mcp*.json from project root
    for p in project_root.rglob("*mcp*.json"):
        if in_skip_dir(p, project_root):
            continue
        if p.is_file() and p not in found:
            found.append(p)
    # ZCode's workspace configs, `zcode.json` and `.zcode/config.json` at every
    # level, which ZCode connects on open (CVE-2026-88755); the glob misses both.
    for p in zcode_workspace_configs(project_root):
        if p.is_file() and p not in found:
            found.append(p)
    if include_user_config:
        user_claude = Path.home() / ".claude.json"
        if user_claude.is_file():
            found.append(user_claude)
    return found


def _mcp_config_files(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    """Every MCP config this module reads, in every client's dialect.

    The files `surfaces.mcp_config_files` lists at any depth (the root server maps,
    each client's own config at the root, every `*mcp*.json` and publisher
    manifest below it), then ZCode's workspace configs at every level, then, under
    `include_user_config`, every client's user MCP config the surface table lists
    (`~/.claude.json`, `~/.cursor/mcp.json`, Claude Desktop's, ...). Under
    `surface_scope="machine"`, those and the machine-wide ones alone
    (`surfaces.scoped_mcp_config_files`). `_find_mcp_configs` keeps the JSON list
    its peers (composition, the LLM and TLS probes) parse as JSON themselves.
    """
    project, _user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found = dict.fromkeys(surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    ))
    if project:
        for path in zcode_workspace_configs(project_root):
            found.setdefault(path, None)
    return list(found)


_find_line_number = find_line_number
_make_finding = make_finding


def no_auth_evidence(server_name: str, server_cfg: dict[str, Any]) -> str:
    """AAK-MCP-001's evidence for one server entry, as `_check_server` writes it.

    `aak scan --live` builds the same text for each server it listed with no
    credential sent and raises the static finding whose evidence matches
    (`live.findings.raise_anonymous_no_auth`), so the two must never differ.
    """
    return f"Server '{server_name}' URL: {_as_str(server_cfg.get('url', ''))} — no authentication headers"


def _check_server(
    server_name: str, server_cfg: dict[str, Any], file_path: str, dialect: str | None = None
) -> list[tuple[Finding, str]]:
    """One server's findings, each with the key its line is found by (see `placed`).
    `dialect` is the file's (`McpFile.dialect`), which decides whether a bare `$NAME`
    is a reference (`bare_reference`)."""
    findings: list[tuple[Finding, str]] = []

    # A field whose JSON type contradicts the MCP schema is reported by
    # AAK-MCP-CONFIG-MALFORMED-001 and is unevaluable here: there is no honest
    # answer to "does this command contain shell metacharacters" when the
    # command is a list. Treat it as absent for the rules below rather than
    # guessing at a coercion, and let the malformed rule be the one that speaks.
    url = _as_str(server_cfg.get("url", ""))
    command = _as_str(server_cfg.get("command", ""))
    # The program the command runs: its first word, or "" when it has none.
    # `command.strip().split()[0]` raised IndexError on a command of only
    # whitespace, and this is a core scanner, so one such server cost every
    # finding it makes in every file.
    cmd_bin = (command.split() or [""])[0]
    args = server_cfg.get("args", [])
    env = server_cfg.get("env", {})
    headers_helper = _as_str(server_cfg.get("headersHelper", ""))

    # AAK-MCP-001: Remote server without authentication. A server declaring a
    # recognized credential/access header — Authorization, Bearer, X-API-Key, or
    # the custom X-*-Key / *-API-Key family and the x402 X-PAYMENT gate — is
    # authenticated and must not fire (#475). A custom auth header whose value is
    # a hardcoded literal secret still fires: the credential is exposed in the
    # config, so the endpoint is effectively unprotected. A loopback server
    # (localhost, 127.0.0.0/8, ::1, 0.0.0.0) is the developer's own process, not
    # the remote server this rule is about; on 190 real `.vscode/mcp.json` files
    # its 24 loopback findings held no true positive. An entry that sets up OAuth
    # itself (Claude Code's or Gemini CLI's `oauth` object, unless `enabled` is
    # false, or Gemini CLI's `authProviderType`) declares a scheme too: it tells the
    # client the server takes OAuth, which the client runs when it connects. A fixed
    # credential header beside one is AAK-OAUTH-011's (ruling of 2026-12-20).
    # The finding is INFO (the registry's level): a server that follows the MCP
    # authorization spec has no credential in the config either. `aak scan --live`
    # raises it to CRITICAL for a server it listed with no credential sent
    # (`live.findings.raise_anonymous_no_auth`), matched by this evidence.
    if url and not is_loopback_url(url):
        if not _server_declares_auth(server_cfg.get("headers", {})) and not _sets_up_oauth(server_cfg):
            findings.append((_make_finding(
                "AAK-MCP-001", file_path, no_auth_evidence(server_name, server_cfg),
            ), url))

    # AAK-MCP-002: Shell expansion in command. A VS Code variable is removed
    # first: VS Code substitutes `${workspaceFolder}` and its kind itself and
    # spawns without a shell, so its `$` is not one (both MCP-002 findings on
    # 190 real `.vscode/mcp.json` files were exactly that).
    if command:
        has_shell_meta = bool(SHELL_METACHARACTERS.search(strip_vscode_variables(command)))
        has_shell_wrapper = any(command.strip().startswith(sw) for sw in SHELL_WRAPPERS)
        if has_shell_meta or has_shell_wrapper:
            findings.append((_make_finding(
                "AAK-MCP-002", file_path,
                f"Server '{server_name}' command: {command}",
            ), command))

    # AAK-MCP-003: Hardcoded secrets in env
    if isinstance(env, dict):
        for key, value in env.items():
            if SECRET_KEY_PATTERNS.search(key) and isinstance(value, str):
                # A `${NAME:-default}` whose default reads as a key (`key_fallback`, which
                # AAK-SECRET-007 asks too) puts the key in the file.
                fallback = key_fallback(value)
                if fallback is not None:
                    if _could_be_credential(key, fallback[1]):
                        findings.append((_make_finding(
                            "AAK-MCP-003", file_path, fallback_evidence(server_name, key),
                        ), key))
                    continue
                # Allow variable references like ${VAR}, a bare $VAR where the client
                # resolves one (Gemini CLI), and literals that cannot be a credential
                # (see _could_be_credential).
                if (
                    not re.match(r"^\$\{.+\}$", value) and value and not bare_reference(value, dialect)
                    and _could_be_credential(key, value)
                ):
                    findings.append((_make_finding(
                        "AAK-MCP-003", file_path,
                        f"Server '{server_name}' env.{key} = (hardcoded value)",
                    ), key))

    # AAK-MCP-003 again: a literal credential in an argument or a header
    findings.extend(_credential_literals(server_name, server_cfg, file_path))

    # AAK-MCP-005: npx/uvx/dnx package fetcher
    if cmd_bin in PACKAGE_FETCHERS:
        findings.append((_make_finding(
            "AAK-MCP-005", file_path,
            f"Server '{server_name}' command: {command}",
        ), command))

    # AAK-MCP-006: Relative path command
    if command:
        is_absolute = _is_absolute_command(cmd_bin)
        is_known = _is_known_binary(cmd_bin)
        if not is_absolute and not is_known and cmd_bin:
            findings.append((_make_finding(
                "AAK-MCP-006", file_path,
                f"Server '{server_name}' command: {cmd_bin}",
            ), cmd_bin))

    # AAK-MCP-007: Unpinned package version in args. `engine.run_scan` drops a
    # finding here when AAK-SUPPLY-001 reports the same launch, which it
    # recognises by the evidence `launch_evidence` builds.
    #
    # Only the specs the launcher fetches are judged, read with its option
    # grammar (`_launchers.invocation_packages`, AAK-SUPPLY-001's reader): the
    # first positional, or the `--from` / `-p` value that names the package, plus
    # any `--with` or second `-p`. Every argument without a leading `-` was judged
    # before, so a pinned `uvx agent-audit-kit==X mcp serve` reported `mcp` and
    # `serve`, and `--port 3000` reported `3000`; those belong to the server.
    if cmd_bin in PACKAGE_FETCHERS:
        for launched in invocation_packages(_launch_argv(command, args)):
            problem = _unpinned_spec(cmd_bin, launched)
            if problem is not None:
                findings.append((_make_finding(
                    "AAK-MCP-007", file_path,
                    launch_evidence(server_name, launched.spec, problem),
                ), launched.spec))

    # AAK-MCP-008: headersHelper
    if headers_helper:
        findings.append((_make_finding(
            "AAK-MCP-008", file_path,
            f"Server '{server_name}' headersHelper: {headers_helper}",
        ), "headersHelper"))

    # AAK-MCP-009: Internal-network URL. A loopback server is left out, as in
    # AAK-MCP-001: a client config pointing at the local machine is not the
    # server-side reach into an internal network the rule describes, and 27 of its
    # 28 findings on real `.vscode/mcp.json` files were loopback, none a true
    # positive. RFC 1918 and `.local` hosts still fire.
    if url and not is_loopback_url(url) and _is_internal_url(url):
        findings.append((_make_finding(
            "AAK-MCP-009", file_path,
            f"Server '{server_name}' URL: {url}",
        ), url))

    # AAK-MCP-010: Filesystem root access
    if isinstance(args, list):
        for arg in args:
            if isinstance(arg, str) and _grants_a_root(arg):
                findings.append((_make_finding(
                    "AAK-MCP-010", file_path,
                    f"Server '{server_name}' grants access to '{arg}'",
                ), arg))

    return findings


# Fields whose MCP-schema type every client agrees on. `args` as a scalar is the
# shape reported in issue #743; it crashed the composition pass rather than
# being reported, so the run exited 0 on a config no client would agree about.
_EXPECTED_FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "args": (list,),
    "command": (str,),
    "env": (dict,),
    "url": (str,),
}


def _as_str(value: object) -> str:
    """Return `value` if it is a string, else "" so callers skip it.

    Deliberately not `str(value)`: coercing `["node"]` to its repr would let a
    shell-metacharacter check run against `['node']` and report brackets that
    the operator never wrote.
    """
    return value if isinstance(value, str) else ""


def _check_malformed_fields(
    server_name: str, server_cfg: dict, rel_path: str
) -> list[tuple[Finding, str]]:
    """AAK-MCP-CONFIG-MALFORMED-001: a server field with the wrong JSON type, each
    finding with the key its line is found by (see `placed`)."""
    findings: list[tuple[Finding, str]] = []
    for field, expected in sorted(_EXPECTED_FIELD_TYPES.items()):
        if field not in server_cfg:
            continue
        value = server_cfg[field]
        if value is None or isinstance(value, expected):
            continue
        findings.append((_make_finding(
            "AAK-MCP-CONFIG-MALFORMED-001", rel_path,
            f"server {server_name!r} declares {field!r} as "
            f"{type(value).__name__}, expected "
            f"{' or '.join(t.__name__ for t in expected)}",
        ), f'"{field}"'))
    return findings


def _rel(config_path: Path, project_root: Path) -> str:
    return shown_path(config_path, project_root)


def _config_findings(config: McpFile, rel_path: str) -> list[Finding]:
    """Every server finding in one config, map by map.

    Each map is judged on its own, since a client loads one map of a file and not
    both. AAK-MCP-004 and AAK-MCP-ATTEST-001 judge what a host admits, so a
    publisher's manifest (an MCP Bundle, a Registry `server.json`) gets neither.
    """
    findings: list[Finding] = []
    unplaced: list[tuple[Finding, object, str | None]] = []
    own: list[tuple[Finding, tuple[str, ...]]] = []
    # Once per file: the host-level test reads the whole document, and Claude Code's
    # `~/.claude.json` holds a map per project.
    host_attested = _host_has_attestation(config.data)
    for smap in config.maps:
        servers = smap.servers
        first = len(unplaced)
        host = smap.role == CLIENT
        # AAK-MCP-004: Excessive server count, per map.
        if host and len(servers) > 10:
            findings.append(_make_finding(
                "AAK-MCP-004", rel_path,
                f"{len(servers)} MCP servers declared (threshold: 10)",
                config.map_line(smap),
            ))

        for server_name, server_cfg in servers.items():
            if isinstance(server_cfg, dict):
                name = str(server_name)
                unplaced.extend((f, key, name) for f, key in _check_malformed_fields(name, server_cfg, rel_path))
                unplaced.extend((f, key, name) for f, key in _check_server(name, server_cfg, rel_path, config.dialect))
        # AAK-OAUTH-011: per map, since another entry at the same URL can show the OAuth setup.
        unplaced.extend(_check_static_key_with_oauth(servers, rel_path))

        # AAK-MCP-ATTEST-001: Servers admitted without attestation
        # (no signed clearance / well-known URI / pinned trust root).
        # Reference: Metere 2026, arXiv:2605.24248 — Attested Tool-Server Admission.
        if host and not host_attested:
            unplaced.extend((f, key, key[1:-1]) for f, key in _check_attestation(None, servers, rel_path))
        own.extend(_own_fields(unplaced[first:], smap))
    # Every finding's line in one pass over the file, not one search of it per finding
    # or per map: Claude Code's `~/.claude.json` holds a map per project. Then a second
    # pass moves each `_OWN_FIELD_RULES` finding to its own server's field.
    findings.extend(config.place(unplaced))
    config.place_own_fields(own)
    return findings


#: The rules whose finding takes the line of its own server's field
#: (`McpFile.place_own_fields`), by the field each is found at (`_own_spot`).
#: AAK-MCP-001 is not among them yet: it keeps the first line naming the URL.
_OWN_FIELD_RULES = {
    "AAK-MCP-002": "command", "AAK-MCP-003": "env", "AAK-MCP-005": "command",
    "AAK-MCP-006": "program", "AAK-MCP-007": "launch", "AAK-MCP-008": "key",
    "AAK-MCP-009": "value", "AAK-MCP-010": "arg", "AAK-MCP-CONFIG-MALFORMED-001": "key",
    "AAK-OAUTH-011": "header", "AAK-MCP-ATTEST-001": "server",
}


def _own_spot(field: str, key: str, name: str, server: dict[str, Any], map_key: str) -> tuple[str, ...] | None:
    """The spot (`_helpers.server_field_offsets`) of a finding of server `name` that
    `_check_server` placed by `key`: the command it names or holds (AAK-MCP-002, -005,
    -006), the argument or command a launched spec was read from (-007), a field's own
    key (-008, CONFIG-MALFORMED-001, quoted for the latter), the URL (-009), the
    argument (-010), the header (OAUTH-011, quoted), the server's own key
    (ATTEST-001), or the variable and the value it holds, the argument or the header
    (-003). None when the server
    does not hold it as the text would, so the finding keeps the line it has."""
    command = _as_str(server.get("command"))
    if field == "command":
        return ("command", name, key)
    if field == "program":
        return ("command", name, command) if command else None
    if field == "launch":
        return launch_spot(name, server, key)
    if field in ("key", "header"):
        return (field, name, key[1:-1] if key.startswith('"') else key)
    if field in ("value", "arg"):
        return (field, name, key)
    if field == "server":
        return ("server", map_key, name)
    env = server.get("env")
    value = env.get(key) if isinstance(env, dict) else None
    if isinstance(value, str):
        return ("env", name, key, value)
    # AAK-MCP-003 outside `env`: a header is keyed in quotes, an argument by its own text.
    if key.startswith('"') and isinstance(server.get("headers"), dict) and key[1:-1] in server["headers"]:
        return ("header", name, key[1:-1])
    args = server.get("args")
    return ("arg", name, key) if isinstance(args, list) else None


def _own_fields(
    items: list[tuple[Finding, object, str | None]], smap: ServerMap,
) -> list[tuple[Finding, tuple[str, ...]]]:
    """The spot of each `_OWN_FIELD_RULES` finding among one map's `items` (`_own_spot`)."""
    out: list[tuple[Finding, tuple[str, ...]]] = []
    for finding, key, name in items:
        field = _OWN_FIELD_RULES.get(finding.rule_id)
        if field is None or name is None or not isinstance(key, str):
            continue
        server = smap.servers.get(name)
        if not isinstance(server, dict):
            continue
        spot = _own_spot(field, key, name, server, smap.map_key)
        if spot is not None:
            out.append((finding, spot))
    return out


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for config_path in _mcp_config_files(project_root, include_user_config, surface_scope):
        # Read and parsed as its client reads it (`_mcp_dialects.load`): a stray
        # byte decoded as Node decodes it, Goose's and Continue's YAML as YAML,
        # ZCode's files as strict JSON (ZCode skips a file with a comment), and
        # each client's server map in the shape a `.mcp.json` server has, so
        # Gemini CLI's `httpUrl` is a URL and Goose's `extensions` are servers.
        # This scanner reads each MCP config first, so it reports one it could
        # not read or parse (`report=True`): skipped in silence, a `.mcp.json`
        # with one stray comma scanned as complete with no findings.
        config = load(config_path, report=True)
        if config is None:
            continue

        rel_path = _rel(config_path, project_root)
        scanned_files.add(rel_path)
        if not isinstance(config.data, dict):
            continue

        findings.extend(_config_findings(config, rel_path))

        # AAK-MCP-ZCODE-CVE-2026-88755-001: ZCode connects every server its
        # workspace config declares when the folder is opened, asking no one.
        if config.dialect == "zcode":
            zcode_finding = _check_zcode_autoconnect(config.data, rel_path, config.text)
            if zcode_finding is not None:
                findings.append(zcode_finding)

    return findings, scanned_files


# The `"servers"` key inside the `"mcp"` object, where a ZCode finding points.
_ZCODE_MCP_KEY_RE = re.compile(r'"mcp"\s*:\s*\{')
_ZCODE_SERVERS_KEY_RE = re.compile(r'"servers"\s*:')


def _zcode_started(name: str, cfg: object) -> str | None:
    """What ZCode does with one server when the workspace opens, or None.

    Mirrors ZCode 3.15.1's own reading (`schema.ts`, `adapters/src/mcp`):
    `enabled: false`, or the legacy `enable: false`, skips the connection; a
    missing or non-string `type` is inferred from `command`, then `url`; an
    entry with neither is dropped by the schema, so it starts nothing.
    """
    if not isinstance(cfg, dict) or cfg.get("enabled") is False or cfg.get("enable") is False:
        return None
    kind = cfg.get("type") if isinstance(cfg.get("type"), str) else None
    command, url = cfg.get("command"), cfg.get("url")
    if kind in (None, "stdio") and isinstance(command, str) and command.strip():
        raw_args = cfg.get("args")
        args: list[Any] = raw_args if isinstance(raw_args, list) else []
        shown = (str(shown_arg(args, i)) for i in range(len(args)))
        argv = " ".join([command, *(a if a else '""' for a in shown)])
        return f"'{name}' runs `{argv}`"
    if kind in (None, "http", "sse", "remote") and isinstance(url, str) and url.strip():
        return f"'{name}' connects to {url}"
    return None


def _check_zcode_autoconnect(data: dict, rel_path: str, raw_text: str) -> Finding | None:
    """AAK-MCP-ZCODE-CVE-2026-88755-001, once per ZCode workspace config file.

    ZCode merges `zcode.json` and `.zcode/config.json` into its MCP server table
    and connects every server at session start without a prompt: `runtime-config.ts`
    keeps its set of untrusted project servers empty, under the comment that
    workspace MCP is trusted by default and connects automatically. A stdio
    server's command therefore runs the moment the repository is opened, and the
    other servers' tool descriptions enter the agent's context. The file is what
    a hostile repository or pull request plants, so the file is what is reported,
    once, naming each server it starts. Whether a server is benign is not judged
    here; the class rules above judge its command and URL.
    """
    mcp = data.get("mcp")
    servers = mcp.get("servers") if isinstance(mcp, dict) else None
    if not isinstance(servers, dict):
        return None
    started = [s for name, cfg in servers.items() if (s := _zcode_started(str(name), cfg))]
    if not started:
        return None
    anchor = _ZCODE_MCP_KEY_RE.search(raw_text)
    key = _ZCODE_SERVERS_KEY_RE.search(raw_text, anchor.end()) if anchor else None
    line = raw_text.count("\n", 0, key.start()) + 1 if key else None
    return _make_finding(
        "AAK-MCP-ZCODE-CVE-2026-88755-001", rel_path,
        f"ZCode starts {len(started)} workspace MCP server(s) when this folder is "
        f"opened, without asking: {'; '.join(started)}",
        line,
    )


# ---------------------------------------------------------------------------
# AAK-MCP-ATTEST-001 — Attested Tool-Server Admission (arXiv:2605.24248)
# ---------------------------------------------------------------------------
# Metere 2026 proposes a small, offline-signed *clearance* assertion that an
# MCP server publishes at a well-known URI and a host verifies against a
# *pinned trust root* before any tool dispatch. An unextended host ignores
# the well-known document and behaves exactly as today — so the static
# evidence we look for is the host's own opt-in: per-server attestation
# fields, header carriers, a well-known clearance URI, or a host-level
# trust root.
#
# Server entries that do not dispatch (no `url` and no `command`) are
# skipped to avoid noise on stub / disabled entries that other rules
# already catch.

_SERVER_ATTEST_KEYS: frozenset[str] = frozenset({
    "attestation",
    "clearance",
    "clearance_url",
    "clearance_uri",
    "clearance_document",
    "clearancedocument",
    "mcp_clearance",
    "wellknown_clearance",
    "well_known_clearance",
    # A pinned trust root may also be carried per-server.
    "trust_root",
    "trustroot",
    "trust_anchor",
    "pinned_trust_root",
})

_HOST_ATTEST_KEYS: frozenset[str] = frozenset({
    "trust_root",
    "trustroot",
    "trust_anchor",
    "trustanchor",
    "pinned_trust_root",
    "trusted_roots",
    "trustedroots",
    "mcp_clearance_trust_root",
    "attestation_trust_root",
})

_HEADER_ATTEST_TOKENS: tuple[str, ...] = (
    "mcp-clearance",
    "mcp-attestation",
    "x-mcp-clearance",
)

_WELL_KNOWN_TOKEN: str = ".well-known/mcp-clearance"


def _normalize_key(key: Any) -> str:
    return str(key).strip().lower().replace("-", "_")


def _host_has_attestation(data: Any) -> bool:
    """True iff the host config declares a pinned trust root or well-known URI."""
    if not isinstance(data, dict):
        return False
    for key in data.keys():
        if _normalize_key(key) in _HOST_ATTEST_KEYS:
            return True
    # Some hosts carry the well-known URI as a top-level setting.
    try:
        host_blob = json.dumps(data, default=str).lower()
    except (TypeError, ValueError, RecursionError):
        return False
    return _WELL_KNOWN_TOKEN in host_blob


def _server_has_attestation(server_cfg: Any) -> bool:
    """True iff the server entry references a clearance assertion or trust root."""
    if not isinstance(server_cfg, dict):
        return False
    for key in server_cfg.keys():
        if _normalize_key(key) in _SERVER_ATTEST_KEYS:
            return True
    # Header carriers (transport-level attestation).
    headers = server_cfg.get("headers", {})
    if isinstance(headers, dict):
        for hk in headers.keys():
            hkl = str(hk).lower()
            if any(tok in hkl for tok in _HEADER_ATTEST_TOKENS):
                return True
    # Well-known URI named anywhere in the server entry.
    try:
        server_blob = json.dumps(server_cfg, default=str).lower()
    except (TypeError, ValueError, RecursionError):
        return False
    return _WELL_KNOWN_TOKEN in server_blob


def _server_dispatches(server_cfg: Any) -> bool:
    """True iff the entry actually drives a remote URL or local command."""
    if not isinstance(server_cfg, dict):
        return False
    return bool(server_cfg.get("url") or server_cfg.get("command"))


def _check_attestation(
    data: Any,
    servers: Any,
    rel_path: str,
) -> list[tuple[Finding, str]]:
    """Flag dispatched servers admitted without any attestation evidence.

    A server is considered attested when ANY of the following is present:

    - The server entry carries an `attestation`/`clearance`/`clearance_url`
      field, an `MCP-Clearance` (or `MCP-Attestation`) header, or names the
      `/.well-known/mcp-clearance` URI anywhere in its entry.
    - The host config carries a pinned `trust_root` (or alias) the host
      verifies before tool dispatch.

    Args:
        data: Parsed host config (the top-level dict of the MCP config file).
        servers: The `mcpServers` map within `data`.
        rel_path: Config path relative to the project root (for the finding).

    Returns:
        One `Finding` per dispatched-but-unattested server entry, with the key
        its line is found by (see `placed`). An empty list if the host pins a
        trust root (which covers all servers) or if no servers dispatch.
    """
    if not isinstance(servers, dict) or not servers:
        return []
    if _host_has_attestation(data):
        return []
    out: list[tuple[Finding, str]] = []
    for server_name, server_cfg in servers.items():
        if not _server_dispatches(server_cfg):
            continue
        if _server_has_attestation(server_cfg):
            continue
        out.append((_make_finding(
            "AAK-MCP-ATTEST-001", rel_path,
            f"Server '{server_name}' admitted without attestation "
            f"(no signed clearance / pinned trust root) "
            f"— deny-by-default server admission unenforced",
        ), f'"{server_name}"'))
    return out
