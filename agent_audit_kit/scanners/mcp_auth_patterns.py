"""Scanner for 2026 MCP authentication-bypass patterns.

Fires AAK-MCP-011 to -015, -017 and -018. Walks Python/TS/JS source files
that look like MCP server implementations plus relevant config files,
matching against regex patterns drawn from CVE-2026-33032 (Nginx-UI, CVSS
9.8) and the 30+ MCP CVEs disclosed in Jan–Feb 2026.

Pattern-based, not taint-based. See `typescript_pattern_scan.py` for the
caveats on what regex detection can and cannot prove.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import find_line_number, make_finding, in_skip_dir, read_text_refusing, relative_posix
from agent_audit_kit.scanners._test_paths import is_test_path


_SCAN_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go"}
_MAX_FILE_BYTES = 512_000

# `@tool` sits outside the leading `\b`: a boundary before `@` needs a word
# character in front, so inside it a `@tool` decorator at the start of a line
# never matched, and a file whose only marker it was went unread.
_MCP_SERVER_HINT = re.compile(
    r"(?:\b(?:createServer|McpServer|createMcpHandler|mcp\.ServeHTTP|FastMCP|"
    r"Server\.run_streamable_http)|@tool)\b"
)

# AAK-MCP-013: CORS wildcard combined with credentials
_CORS_WILDCARD_RE = re.compile(
    r'Access-Control-Allow-Origin["\'\s:=,]+[\'"]\*[\'"]',
    re.IGNORECASE,
)
_CORS_CREDENTIALS_RE = re.compile(
    r'Access-Control-Allow-Credentials["\'\s:=,]+[\'"]?true',
    re.IGNORECASE,
)

# AAK-MCP-014: auth token in URL query param
_AUTH_IN_QUERY_RE = re.compile(
    r"""[?&](?:access_token|api_key|token|auth|bearer)=|"""
    r"""query_params\.get\(\s*['"](?:access_token|api_key|token|auth|bearer)['"]|"""
    r"""req(?:uest)?\.query\.(?:access_token|api_key|token|auth|bearer)\b""",
    re.IGNORECASE,
)

# AAK-MCP-015: user-controlled path to file open. Python's `Path` is matched by
# its case. Through 0.7.16 the arm read `Path\s*\(` before the shared `\s*\(`,
# so it needed two opening parentheses and matched no `Path` call.
_RESOURCE_OPEN_RE = re.compile(
    r"""\b(?:open|fs\.(?:readFile|readFileSync)|(?-i:Path))\s*\(\s*(req|request|params|input|args|tool_input|path|file|user_\w+)\b""",
    re.IGNORECASE,
)
# In JavaScript and TypeScript `path` and `file` are names, not inputs. Through
# 0.7.16 a `readFile` of `path.join(dir, name)`, the Node `path` module, and an
# `open` of a `const path = join(dir, "x.lock")` the file builds itself were
# read as a request's path. A `path` or `file` the file declares counts
# only when the first line of a declaration's value names a request value or a
# destructured tool argument; the TypeScript arm below follows those through
# `path.join`.
_TS_LOCAL_PATH_RE = re.compile(
    r"\b(?:const|let|var)[ \t]+(path|file)[ \t]*(?::[^=;\n]*)?=([^;\n]*)"
)
_TS_REQUEST_NAME_RE = re.compile(r"\b(?:req|request|params|input|args|tool_input|user_\w+)\b", re.IGNORECASE)
_TS_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")

# AAK-MCP-015, TypeScript tool-handler arm (CVE-2026-94044). The regex above wants
# the request value as the direct first argument of `open` / `fs.readFile`. The
# commonest form of this bug routes it through `path.join` into a variable first,
# and `fs.writeFile` was not a sink at all, so a full scan of the upstream
# app/api/mcp/route.ts reported nothing. This arm follows a name a tool handler
# destructures (`async ({ filePath }) =>`) through one `path.join` / `path.resolve`
# to an fs read or write, and stays silent when the joined path is checked in
# between. Regex and proximity, not data flow, like the language arms of the
# STDIO command-injection family.
_TS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs"})
_TS_HANDLER_PARAMS_RE = re.compile(r"\(\s*\{([^{}()]*)\}\s*(?::[^()=]*)?\)\s*=>")
_TS_JOIN_ARGS = r"\(((?:[^()]|\([^()]*\))*)\)"
_TS_JOIN_ASSIGN_RE = re.compile(
    r"\b(?:const|let|var)\s+(\w+)\s*=\s*path\.(join|resolve)\s*" + _TS_JOIN_ARGS
)
_TS_FS_SINK = (
    r"fs\.(?:promises\.)?(readFile|readFileSync|writeFile|writeFileSync|appendFile|"
    r"appendFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rm|rmSync)"
)
_TS_INLINE_SINK_RE = re.compile(
    _TS_FS_SINK + r"\s*\(\s*path\.(join|resolve)\s*" + _TS_JOIN_ARGS
)
# One handler body: a sink further away than this is not read as the same flow.
_TS_FLOW_WINDOW = 800


def _ts_handler_params(text: str) -> set[str]:
    """Local names tool handlers destructure: `({ filePath, content: body })`."""
    names: set[str] = set()
    for m in _TS_HANDLER_PARAMS_RE.finditer(text):
        for item in m.group(1).split(","):
            local = item.split("=")[0].split(":")[-1].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                names.add(local)
    return names


def _ts_is_guarded(between: str, var: str) -> bool:
    """A containment check on ``var`` between the join and its sink.

    `startsWith` against a base, `path.relative`, `realpath`, or any `if` naming
    the variable that throws or returns, which is how a helper such as
    `if (!inside(fullPath)) throw` reads. Deliberately generous: a check this
    does not understand silences the arm rather than accusing a guarded handler.
    """
    v = re.escape(var)
    return bool(
        re.search(rf"\b{v}\s*\.\s*startsWith\s*\(", between)
        or re.search(rf"path\.relative\s*\([^)]*\b{v}\b", between)
        or re.search(rf"realpath\w*\s*\(\s*{v}\b", between)
        or re.search(rf"\bif\s*\([^;{{]*\b{v}\b[^;{{]*\)\s*\{{?\s*(?:throw|return)\b", between)
    )


def _ts_local_names(text: str, params: set[str]) -> set[str]:
    """The `path` and `file` names a JS/TS file declares from values that name
    no request value or tool argument: locals, not inputs."""
    local: set[str] = set()
    tainted: set[str] = set()
    for m in _TS_LOCAL_PATH_RE.finditer(text):
        value = m.group(2)
        reads = _TS_REQUEST_NAME_RE.search(value) or not params.isdisjoint(_TS_IDENT_RE.findall(value))
        (tainted if reads else local).add(m.group(1))
    return local - tainted - params


def _resource_open(text: str, is_ts: bool) -> re.Match[str] | None:
    """The first file open that takes a request's path.

    In a JS/TS file a `path` followed by `.` is the Node module, and a `path`
    or `file` the file declares (see `_ts_local_names`) is a local; neither is
    a request's path.
    """
    if not is_ts:
        return _RESOURCE_OPEN_RE.search(text)
    local: set[str] | None = None
    for m in _RESOURCE_OPEN_RE.finditer(text):
        name = m.group(1)
        if name not in ("path", "file"):
            return m
        if name == "path" and text[m.end(): m.end() + 1] == ".":
            continue
        if local is None:
            local = _ts_local_names(text, _ts_handler_params(text))
        if name not in local:
            return m
    return None


def _ts_tool_path_traversal(text: str) -> list[tuple[int, str]]:
    """``(offset, evidence)`` for each tool argument joined onto a path and read
    or written with no containment check in between."""
    names = _ts_handler_params(text)
    if not names:
        return []
    arg_re = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\b")
    hits: list[tuple[int, str]] = []
    for m in _TS_JOIN_ASSIGN_RE.finditer(text):
        var, fn, args = m.group(1), m.group(2), m.group(3)
        if not arg_re.search(args) or "basename(" in args:
            continue
        window = text[m.end(): m.end() + _TS_FLOW_WINDOW]
        sink = re.search(_TS_FS_SINK + r"\s*\(\s*" + re.escape(var) + r"\b", window)
        if sink is None or _ts_is_guarded(window[: sink.start()], var):
            continue
        hits.append((m.start(), (
            f"`{var} = path.{fn}({args[:80]})` reaches `fs.{sink.group(1)}` "
            "with no containment check"
        )))
    for m in _TS_INLINE_SINK_RE.finditer(text):
        sink_name, fn, args = m.group(1), m.group(2), m.group(3)
        if arg_re.search(args) and "basename(" not in args:
            hits.append((m.start(), (
                f"`fs.{sink_name}(path.{fn}({args[:80]}))` with no containment check"
            )))
    return hits

# AAK-MCP-017: plain HTTP (not HTTPS) bind in server config
_PLAIN_HTTP_BIND_RE = re.compile(
    r"""(?:listen|bind|serve)\s*\(\s*['"]?http://[^'"\s]*[0-9.]+""",
    re.IGNORECASE,
)

# AAK-MCP-011/012: MCP handler without auth middleware / empty allowlist
_ALLOWLIST_EMPTY_RE = re.compile(
    r"""\b(?:ip_?allowlist|allowed_?ips|cidr_?allowlist)\s*[:=]\s*(?:\[\s*\]|None|null|"")""",
    re.IGNORECASE,
)

# AAK-MCP-011 Python FastAPI / aiohttp handler without Depends(auth) or similar:
# an `@app.<verb>("/mcp...")` route whose decorator closes at its first `)` and
# is followed by the `def` it decorates.
_FASTAPI_MCP_ROUTE_RE = re.compile(
    r"""@app\.(?:get|post|put|patch|delete)\(\s*['"]/mcp[^'"]*['"]""",
    re.IGNORECASE,
)
_FASTAPI_ROUTE_DEF_RE = re.compile(
    r"""\)\s*(?:async\s+)?def\s+\w+\([^)]*\)\s*(?::|->)""",
    re.IGNORECASE,
)


def _first_fastapi_mcp_handler(text: str) -> tuple[int, int] | None:
    """Span of the first MCP route with the `def` it decorates.

    This was one DOTALL pattern, `<route>[^)]*\\)\\s*(?:async\\s+)?def...`.
    Every route before the same `)` read to it, so a file of routes and no
    `)` took the square of its length, and each `def` check depends only on
    that `)`, so it is made once per `)`. `\\s*(?::|\\s*->)` became
    `\\s*(?::|->)`: the second `\\s*` only split a run of blanks every way.
    """
    tried_close = close = -1
    pos = 0
    while True:
        route = _FASTAPI_MCP_ROUTE_RE.search(text, pos)
        if route is None:
            return None
        if route.end() > close:
            close = text.find(")", route.end())
            if close < 0:
                return None
        if close != tried_close:
            handler = _FASTAPI_ROUTE_DEF_RE.match(text, close)
            if handler:
                return route.start(), handler.end()
            tried_close = close
        pos = route.start() + 1

# AAK-MCP-018: no rate limit mention near handler
_RATELIMIT_HINT_RE = re.compile(
    r"\b(?:ratelimit|rate_?limit|throttle|limiter)\b",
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


def _check_file(path: Path, project_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    if is_test_path(relative_posix(path, project_root)):   # a test file is not the server
        return findings
    try:
        text = read_text_refusing(path, _MAX_FILE_BYTES, errors="replace")
    except OSError:
        return findings
    if not _MCP_SERVER_HINT.search(text):
        return findings
    rel = relative_posix(path, project_root)

    if _CORS_WILDCARD_RE.search(text) and _CORS_CREDENTIALS_RE.search(text):
        findings.append(
            make_finding(
                "AAK-MCP-013",
                rel,
                "Wildcard CORS combined with Access-Control-Allow-Credentials: true",
                line_number=find_line_number(text, "Access-Control-Allow-Origin"),
            )
        )

    if _AUTH_IN_QUERY_RE.search(text):
        m = _AUTH_IN_QUERY_RE.search(text)
        findings.append(
            make_finding(
                "AAK-MCP-014",
                rel,
                f"Auth credential passed via URL query param: {m.group(0)!r}" if m else "query-param auth",
                line_number=find_line_number(text, m.group(0)) if m else None,
            )
        )

    is_ts = path.suffix.lower() in _TS_EXTS
    m = _resource_open(text, is_ts)
    if m is not None:
        findings.append(
            make_finding(
                "AAK-MCP-015",
                rel,
                f"User-controlled path passed to file open: {m.group(0)!r}",
                line_number=text.count("\n", 0, m.start()) + 1 if is_ts else find_line_number(text, m.group(0)),
            )
        )

    if is_ts:
        # A line the direct-argument regex above already reported is not repeated.
        reported = {f.line_number for f in findings if f.rule_id == "AAK-MCP-015"}
        for offset, evidence in _ts_tool_path_traversal(text):
            line = text.count("\n", 0, offset) + 1
            if line in reported:
                continue
            reported.add(line)
            findings.append(
                make_finding(
                    "AAK-MCP-015",
                    rel,
                    f"Tool argument joined onto a path: {evidence}",
                    line_number=line,
                )
            )

    if _PLAIN_HTTP_BIND_RE.search(text):
        findings.append(
            make_finding(
                "AAK-MCP-017",
                rel,
                "MCP server binds to plain HTTP (no TLS)",
                line_number=find_line_number(text, "http://"),
            )
        )

    if _ALLOWLIST_EMPTY_RE.search(text):
        findings.append(
            make_finding(
                "AAK-MCP-012",
                rel,
                "IP allowlist defaulted to empty (allow-all)",
                line_number=find_line_number(text, "allowlist"),
            )
        )

    handler = _first_fastapi_mcp_handler(text)
    if handler:
        start, end = handler
        surrounding = text[max(0, start - 200) : end]
        if "Depends(" not in surrounding and "@require_auth" not in surrounding:
            findings.append(
                make_finding(
                    "AAK-MCP-011",
                    rel,
                    "FastAPI /mcp* handler with no auth dependency",
                    line_number=find_line_number(text, "/mcp"),
                )
            )

    if "/mcp" in text and not _RATELIMIT_HINT_RE.search(text):
        findings.append(
            make_finding(
                "AAK-MCP-018",
                rel,
                "MCP handler declared without rate-limit keyword anywhere in file",
                line_number=find_line_number(text, "/mcp"),
            )
        )

    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in _iter_source(project_root):
        rel = relative_posix(path, project_root)
        scanned.add(rel)
        findings.extend(_check_file(path, project_root))
    return findings, scanned
