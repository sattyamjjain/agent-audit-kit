"""AAK-MCP-DEST-UNVALIDATED-001 — an MCP destination reaches a fetch unguarded.

Two CVEs, one rule, two arms. Written from the 2026-09-08 NVD re-read of #693 and
#699, which showed the pair are not duplicates but the two ends of the same
defect — and that a detector written for either shape alone misses the other.

**Arm A — asymmetry (CVE-2026-85666, OGX / ex-Llama Stack, HIGH 7.5).** NVD:

    MCP tool definitions accept a `server_url` parameter (along with headers and
    authorization values) that is fetched server-side without destination
    validation; *the existing `validate_url_not_private()` guard used for other
    URL inputs is not applied to `server_url`*.

The guard is present. It is called. It is simply not called on this one input.
That is a *within-file inconsistency*, and it is the same class this scanner
already detects at two other layers: auth middleware on `/mcp` but not its twin
`/mcp_message` (CVE-2026-33032, `AAK-MCP-MIDDLEWARE-*`), and a tool gate checked
in `tools/list` but not `tools/call` (CVE-2026-46519). Asymmetry is a much
stronger signal than absence, because the negative case — a module that guards
every destination — is exactly what it passes.

**Arm B — absence (CVE-2026-86122, Rowboat, MEDIUM 5.0).** NVD: Rowboat "fails to
validate custom MCP server and webhook URLs". No guard exists anywhere, so there
is no correct sibling call to compare against and Arm A can never fire. Arm B is
the floor: a destination read from MCP configuration reaches an outbound fetch
and nothing in the module resolves or range-checks anything.

Deliberately narrow, in three ways, because ten `AAK-SSRF-*` rules already exist
and a loose eleventh would report what they report:

  * the destination must be **configuration-shaped** — `server_url`,
    `webhook_url`, `mcp_server_url` and friends, or a `.get("...url")` lookup —
    not any URL. `AAK-MCP-SSRF-001` already owns caller-supplied *tool arguments*;
    this owns destinations that arrive through MCP config.
  * the file must be MCP-relevant. A generic webhook client is not this bug.
  * guard recognition is imported from `ssrf_toctou` rather than re-listed, so a
    guard the other scanner learns to recognise is one this scanner recognises
    too. Divergent copies of that vocabulary is how one of them goes stale.
"""

from __future__ import annotations

import ast
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import in_skip_dir, make_finding, parse_python, read_text_capped, relative_posix, walk_nodes
from .ssrf_toctou import _guard_functions, _is_validator_name

RULE_ID = "AAK-MCP-DEST-UNVALIDATED-001"

# Destination names that arrive through MCP server / webhook configuration.
# Bare `url` is deliberately absent: it is the single most common identifier in
# any HTTP code and would turn this into the file-wide matcher #593 removed.
_DEST_TOKENS = (
    "server_url", "serverurl", "mcp_url", "mcp_server_url", "webhook_url",
    "callback_url", "endpoint_url", "upstream_url", "remote_url", "target_url",
    "server_uri", "webhook_uri", "endpoint_uri", "sse_url",
)
# `base_url` was in the list above until the first self-scan, which fired it on
# tests/fixtures/cves/cve-2026-73498-mcp-atlassian/negative/attachments.py -- a
# fixture whose whole job is to be clean. It was right to fire and the rule was
# wrong: `base_url` in an API client is the *service's own* address, configured
# once and not steerable by a caller, which is the opposite of the destination
# this rule is about. Dropped rather than special-cased, because every API client
# in the corpus has one.

_FETCH_CALLEES = frozenset({
    "get", "post", "put", "patch", "delete", "head", "request", "send",
    "urlopen", "fetch", "stream", "open",
})
_FETCH_MODULES = frozenset({
    "requests", "httpx", "aiohttp", "urllib", "session", "client",
    "http", "urlopen", "websockets",
})

_MCP_MARKERS = ("mcp", "modelcontext", "tool_call", "tools/call", "list_tools")


def _is_dest_name(name: str | None) -> bool:
    if not name:
        return False
    low = name.lower().lstrip("_")
    return any(low == t or low.endswith("_" + t) or low.startswith(t) for t in _DEST_TOKENS)


def _callee(node: ast.Call, roots: dict[int, ast.AST]) -> tuple[str | None, str | None]:
    """(attribute name, receiver root) for a call, either may be None.

    The receiver walk descends through `Call` as well as `Attribute`, because the
    idiomatic async client is constructed inline —
    `httpx.AsyncClient().get(url)` — and a walk that stops at the first `Call`
    reports no receiver, which is how the first draft of this scanner missed the
    OGX shape it was written for.

    `roots` holds the root each walk found, for every node it passed, for the one
    file being analysed (by `id`, while its tree is alive). Every call of a chain
    such as `x.join(a).join(a)...` walked the calls below it again, N * N / 2
    steps for N calls, so a 1 MB file of 1,000-call chains took 56 s; a walk now
    stops at the first node whose root it already knows.
    """
    f = node.func
    if isinstance(f, ast.Name):
        return f.id, None
    if isinstance(f, ast.Attribute):
        chain: list[ast.AST] = []
        root: ast.AST = f.value
        while id(root) not in roots:
            if isinstance(root, (ast.Attribute, ast.Await)):
                chain.append(root)
                root = root.value
            elif isinstance(root, ast.Call):
                chain.append(root)
                root = root.func
            else:
                break
        else:
            root = roots[id(root)]
        for link in chain:
            roots[id(link)] = root
        return f.attr, root.id if isinstance(root, ast.Name) else None
    return None, None


def _is_fetch(node: ast.Call, roots: dict[int, ast.AST]) -> bool:
    attr, root = _callee(node, roots)
    if attr is None:
        return False
    if attr in ("urlopen", "fetch"):
        return True
    if attr not in _FETCH_CALLEES:
        return False
    # `.get(...)` on a dict is not a fetch. Require an HTTP-ish receiver.
    return bool(root and root.lower() in _FETCH_MODULES)


def _dest_names_in(node: ast.AST, read: set[int] | None = None) -> set[str]:
    """Configuration-shaped destination identifiers reachable in an expression.

    Covers three forms the two CVEs actually use: a bare name (`server_url`), an
    attribute (`cfg.server_url`), and a string-keyed lookup
    (`body["server_url"]`, `cfg.get("webhook_url")`). Every node read is added to
    `read`, when given.
    """
    out: set[str] = set()
    for sub in walk_nodes(node):
        if read is not None:
            read.add(id(sub))
        if isinstance(sub, ast.Name) and _is_dest_name(sub.id):
            out.add(sub.id)
        elif isinstance(sub, ast.Attribute) and _is_dest_name(sub.attr):
            out.add(sub.attr)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and _is_dest_name(sub.value):
            out.add(sub.value)
    return out


def _guarded_names(tree: ast.AST, guards: set[str], roots: dict[int, ast.AST]) -> set[str]:
    """Identifiers passed to a guard call anywhere in the module.

    An argument inside the argument of a guard call already read is not read
    again: what it names is already in the set. `ast.walk` reaches a call before
    any call inside it. Reading each nested guard's whole argument again cost up
    to 200 times the argument, the nesting Python's parser allows: 190 nested
    `validate_url(` around a tuple of names took 3.0 s at 100 KB.
    """
    out: set[str] = set()
    read: set[int] = set()
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        attr, _ = _callee(node, roots)
        if not (_is_validator_name(attr) or (attr in guards)):
            continue
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            if id(arg) in read:
                continue
            for sub in walk_nodes(arg):
                read.add(id(sub))
                if isinstance(sub, ast.Name):
                    out.add(sub.id)
                elif isinstance(sub, ast.Attribute):
                    out.add(sub.attr)
                elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    out.add(sub.value)
    return out


def _analyze(text: str, rel: str) -> list[Finding]:
    low = text.lower()
    if not any(m in low for m in _MCP_MARKERS):
        return []
    try:
        tree = parse_python(text, rel)
    except SyntaxError:
        return []

    guards = _guard_functions(tree, text)
    roots: dict[int, ast.AST] = {}
    guarded = _guarded_names(tree, guards, roots)
    # Does the module guard *anything*? Distinguishes Arm A from Arm B.
    has_any_guard = bool(guarded) or bool(guards)

    findings: list[Finding] = []
    seen: set[str] = set()
    # Every node under a fetch argument already read. An argument inside one, as in
    # `requests.get(requests.get(server_url))`, names nothing that is not already
    # in `seen` or `guarded`, since `ast.walk` reaches the outer fetch first, so it
    # is skipped. Reading each nested fetch's whole argument again cost up to 200
    # times the argument: 190 nested `requests.get(` around a tuple of names took
    # 55 s at 400 KB.
    read: set[int] = set()
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call) or not _is_fetch(node, roots):
            continue
        args = list(node.args) + [kw.value for kw in node.keywords]
        for arg in args:
            if id(arg) in read:
                continue
            dests = _dest_names_in(arg, read)
            for d in sorted(dests):
                if d in guarded or d in seen:
                    continue
                seen.add(d)
                if has_any_guard:
                    ev = (
                        f"`{d}` reaches an outbound fetch with no destination check, "
                        f"while this module does guard other URL inputs "
                        f"({', '.join(sorted(guarded | guards)[:3])}). A guard applied "
                        f"to some destinations and not all is the CVE-2026-85666 shape."
                    )
                else:
                    ev = (
                        f"`{d}` is taken from MCP configuration and reaches an outbound "
                        f"fetch, and nothing in this module resolves or range-checks a "
                        f"destination. This is the CVE-2026-86122 shape."
                    )
                findings.append(make_finding(RULE_ID, rel, ev, node.lineno))
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in project_root.rglob("*.py"):
        if in_skip_dir(path, project_root):
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = read_text_capped(path, 1_000_000, errors="replace")
        except OSError:
            continue
        rel = relative_posix(path, project_root)
        hits = _analyze(text, rel)
        if hits:
            findings.extend(hits)
            scanned.add(rel)
    return findings, scanned
