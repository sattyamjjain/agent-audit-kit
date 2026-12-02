"""AAK-AUTH-PREFIX-001: auth middleware that checks credentials only under a path prefix.

CVE-2026-140348 (aiui before 0.3.155): `AuthEnforcementMiddleware` answered 401 only when
`path.startswith("/api/")`, while /agents, /sessions, /teams and /run were registered outside
`/api`. 0.3.155 inverted the test: deny by default, with a short exempt list.

On 8941b7a the vulnerable shape scored cleaner than no auth and the same as full auth:
AAK-MCP-HTTP-NOAUTH-SERVER-001 cleared a file on any auth marker anywhere in it. That rule now
asks this one whether the marker's middleware leaves an MCP route out.

The upstream files were read on 2026-12-02: aiui 0.3.154's praisonaiui/server.py fires on line
2872 (`if path.startswith("/api/") and path not in self.EXEMPT_PATHS:`), CRITICAL, naming 22
routes outside the prefix from GET /me (line 3163) and GET /agents (line 3164) on; 0.3.155's,
whose middleware returns 401 unless the path is exempt or public, does not. Those files are
not committed here; `py_aiui_asgi` is their shape.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._route_scoped_auth import scoped_auth
from agent_audit_kit.scanners.mcp_middleware import scan
from agent_audit_kit.scoring import compute_score

FIXTURES = Path(__file__).parent / "fixtures" / "auth_prefix"
RULE = "AAK-AUTH-PREFIX-001"
NOAUTH = "AAK-MCP-HTTP-NOAUTH-SERVER-001"
# Built here so this file reads as no MCP server to AAK's own self-scan.
ENDPOINT = "/" + "mcp"
ANY_HOST = ".".join("0" * 4)
TAIL = ("these routes skip the auth check; invert the test (require auth unless the path is on a "
        "short public list), CVE-2026-140348")


def _found(root: Path) -> list:
    return [f for f in scan(root)[0] if f.rule_id == RULE]


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


_FASTAPI_HEAD = (
    "from fastapi import FastAPI, Request\n"
    "from fastapi.responses import JSONResponse\n"
    "app = FastAPI()\n"
)


def _prefix_middleware(test: str = 'request.url.path.startswith("/api/")') -> str:
    return (
        '@app.middleware("http")\n'
        "async def guard(request: Request, call_next):\n"
        f"    if {test}:\n"
        '        if request.headers.get("authorization") != "Bearer k":\n'
        '            return JSONResponse({"detail": "no"}, status_code=401)\n'
        "    return await call_next(request)\n"
    )


# ---- the registry -----------------------------------------------------------------------


def test_the_rule_sits_beside_noauth_and_takes_mcpwns_controls() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.category is RULES[NOAUTH].category
    assert rule.title == "Auth middleware guards only a path prefix; routes outside it are open"
    assert rule.sarif_name == "RouteScopedAuthMiddleware"
    assert rule.cve_references == ["CVE-2026-140348"]
    assert "CWE-306" in rule.description
    assert rule.aicm_references == RULES["AAK-MCPWN-001"].aicm_references == ["IAM-01"]
    assert rule.limitations


# ---- the fixtures -------------------------------------------------------------------------


@pytest.mark.parametrize(("case", "severity", "line", "routes"), [
    ("py_aiui_asgi", Severity.CRITICAL, 29, ["GET /agents (line 59)", "POST /sessions (line 60)", "POST /run (line 61)"]),
    ("py_fastapi_mw", Severity.CRITICAL, 14, ["POST /run (line 25)"]),
    ("py_starlette_dispatch", Severity.HIGH, 16, ["GET /reports (line 31)"]),
    ("py_mcp_outside", Severity.CRITICAL, 19, [f"POST {ENDPOINT} (line 31)"]),
    ("js_use_prefix", Severity.CRITICAL, 8, [f"POST {ENDPOINT} (line 12)"]),
    ("js_inline_prefix", Severity.CRITICAL, 10, ["POST /run (line 20)"]),
])
def test_a_prefix_scoped_middleware_is_reported(case: str, severity: Severity, line: int, routes: list[str]) -> None:
    found = _found(FIXTURES / case)
    assert len(found) == 1, case
    assert found[0].severity is severity
    assert found[0].line_number == line
    assert found[0].evidence.endswith(TAIL)
    assert f"the auth middleware at line {line} checks credentials only for paths starting with" in found[0].evidence
    for route in routes:
        assert route in found[0].evidence


@pytest.mark.parametrize("case", [
    "py_deny_default", "py_all_under_prefix", "py_exempt_static_only", "js_use_global", "py_mcp_global_auth",
    "test_path_copy",
])
def test_deny_by_default_full_cover_public_routes_and_test_files_are_silent(case: str) -> None:
    assert _found(FIXTURES / case) == []


def test_the_outside_mcp_route_now_counts_against_noauth() -> None:
    """The order's measurement: on 8941b7a the prefix-gated /mcp app and its global-auth twin
    both gave AAK-MCP-016 alone. Now the prefix-gated one also has NOAUTH-001 and this rule,
    and scores below its twin."""
    outside = run_scan(project_root=FIXTURES / "py_mcp_outside")
    global_auth = run_scan(project_root=FIXTURES / "py_mcp_global_auth")
    assert {RULE, NOAUTH} <= {f.rule_id for f in outside.findings}
    assert not {RULE, NOAUTH} & {f.rule_id for f in global_auth.findings}
    noauth = next(f for f in outside.findings if f.rule_id == NOAUTH)
    assert "auth middleware covers only a path prefix the MCP route is outside of" in noauth.evidence
    compute_score(outside)
    compute_score(global_auth)
    assert outside.score is not None and global_auth.score is not None
    assert outside.score < global_auth.score


def test_the_express_mount_twin_reaches_noauth_too() -> None:
    assert NOAUTH in {f.rule_id for f in run_scan(project_root=FIXTURES / "js_use_prefix").findings}
    assert NOAUTH not in {f.rule_id for f in run_scan(project_root=FIXTURES / "js_use_global").findings}


# ---- what counts as scoped ----------------------------------------------------------------


@pytest.mark.parametrize("test", [
    'request.url.path.startswith(("/api/", "/v1/"))',
    're.match(r"^/api/", request.url.path)',
    '"/api/" in request.url.path',
    'request.scope["path"].startswith(PROTECTED)',
])
def test_each_positive_path_test_scopes_the_middleware(tmp_path: Path, test: str) -> None:
    head = "import re\n" + _FASTAPI_HEAD + 'PROTECTED = ("/api/",)\n'
    _write(tmp_path, {"s.py": head + _prefix_middleware(test) + '@app.post("/run")\nasync def run():\n    return {}\n'})
    found = _found(tmp_path)
    assert len(found) == 1 and "POST /run" in found[0].evidence, test


@pytest.mark.parametrize("test", [
    'request.url.path not in PUBLIC',
    'not request.url.path.startswith(("/health", "/static"))',
    'request.method != "OPTIONS"',
    'is_api(request.url.path)',
])
def test_a_test_that_does_not_narrow_the_path_covers_every_route(tmp_path: Path, test: str) -> None:
    head = _FASTAPI_HEAD + 'PUBLIC = {"/health"}\n'
    _write(tmp_path, {"s.py": head + _prefix_middleware(test) + '@app.post("/run")\nasync def run():\n    return {}\n'})
    assert _found(tmp_path) == [], test


def test_an_early_pass_through_scopes_what_follows(tmp_path: Path) -> None:
    middleware = (
        '@app.middleware("http")\n'
        "async def guard(request: Request, call_next):\n"
        '    if not request.url.path.startswith("/admin"):\n'
        "        return await call_next(request)\n"
        '    if request.headers.get("x-api-key") != "k":\n'
        "        raise HTTPException(status_code=403)\n"
        "    return await call_next(request)\n"
    )
    _write(tmp_path, {"s.py": _FASTAPI_HEAD + middleware + '@app.get("/reports")\nasync def reports():\n    return {}\n'})
    found = _found(tmp_path)
    assert [f.severity for f in found] == [Severity.HIGH]
    assert 'starting with "/admin"' in found[0].evidence and "GET /reports (line 11)" in found[0].evidence


def test_a_refusal_in_a_helper_method_counts_where_it_is_called(tmp_path: Path) -> None:
    middleware = (
        "class Guard:\n"
        "    def __init__(self, app):\n        self.app = app\n"
        "    async def _check(self, scope, receive, send):\n"
        '        if dict(scope["headers"]).get(b"authorization") != b"Bearer k":\n'
        '            await send({"type": "http.response.start", "status": 401})\n'
        "            return False\n"
        "        return True\n"
        "    async def __call__(self, scope, receive, send):\n"
        '        if scope["path"].startswith("/api/") and not await self._check(scope, receive, send):\n'
        "            return\n"
        "        await self.app(scope, receive, send)\n"
        "app.add_middleware(Guard)\n"
    )
    deny_default = middleware.replace('scope["path"].startswith("/api/") and ', "")
    route = '@app.post("/agents/run")\nasync def run():\n    return {}\n'
    _write(tmp_path / "scoped", {"s.py": _FASTAPI_HEAD + middleware + route})
    _write(tmp_path / "default", {"s.py": _FASTAPI_HEAD + deny_default + route})
    assert [f.severity for f in _found(tmp_path / "scoped")] == [Severity.CRITICAL]
    assert _found(tmp_path / "default") == []


def test_routers_count_where_the_file_mounts_them(tmp_path: Path) -> None:
    head = _FASTAPI_HEAD + "from fastapi import APIRouter\n" + _prefix_middleware()
    included = ('router = APIRouter(prefix="/tools")\n@router.post("/call")\nasync def call():\n    return {}\n'
                'app.include_router(router)\n')
    under_api = included.replace("app.include_router(router)", 'app.include_router(router, prefix="/api")')
    elsewhere = included.replace("app.include_router(router)\n", "")
    _write(tmp_path / "included", {"s.py": head + included})
    _write(tmp_path / "under_api", {"s.py": head + under_api})
    _write(tmp_path / "elsewhere", {"s.py": head + elsewhere})
    assert "POST /tools/call" in _found(tmp_path / "included")[0].evidence
    assert _found(tmp_path / "under_api") == []
    assert _found(tmp_path / "elsewhere") == []


def test_a_route_with_its_own_credential_or_on_the_exempt_list_is_not_open(tmp_path: Path) -> None:
    own = ('@app.post("/run")\nasync def run(user=Depends(get_current_user)):\n    return {}\n'
           '@app.get("/status")\nasync def status():\n    return {}\n')
    exempt = _prefix_middleware('request.url.path.startswith("/api/") or request.url.path in OPEN')
    _write(tmp_path / "own", {"s.py": _FASTAPI_HEAD + _prefix_middleware() + own})
    found = _found(tmp_path / "own")
    assert len(found) == 1 and "GET /status" in found[0].evidence and "/run" not in found[0].evidence
    exempted = (_FASTAPI_HEAD + 'OPEN = {"/status"}\n' + exempt
                + '@app.get("/status")\nasync def status():\n    return {}\n')
    _write(tmp_path / "exempt", {"s.py": exempted})
    assert _found(tmp_path / "exempt") == []


def test_a_middleware_that_reads_no_credential_is_not_auth(tmp_path: Path) -> None:
    csrf = _prefix_middleware().replace('request.headers.get("authorization") != "Bearer k"',
                                        'request.method == "POST" and not same_site(request)')
    _write(tmp_path, {"s.py": _FASTAPI_HEAD + csrf + '@app.post("/run")\nasync def run():\n    return {}\n'})
    assert _found(tmp_path) == []


def test_a_wide_bind_makes_a_quiet_route_critical(tmp_path: Path) -> None:
    body = _FASTAPI_HEAD + _prefix_middleware() + '@app.get("/reports")\nasync def reports():\n    return {}\n'
    _write(tmp_path / "loop", {"s.py": body})
    _write(tmp_path / "wide", {"s.py": body + f'import uvicorn\nuvicorn.run(app, host="{ANY_HOST}")\n'})
    assert [f.severity for f in _found(tmp_path / "loop")] == [Severity.HIGH]
    assert [f.severity for f in _found(tmp_path / "wide")] == [Severity.CRITICAL]


@pytest.mark.parametrize(("source", "fires"), [
    ('app.use("/api/*", bearerAuth({ token }));\napp.post("/agents", h);\n', True),
    ('const api = express.Router();\napi.post("/run", h);\napp.use("/api", requireAuth(), api);\n'
     'app.post("/upload", h);\n', True),
    ('const api = express.Router();\napi.post("/run", h);\napp.use("/api", requireAuth(), api);\n', False),
    ('app.use((req, res, next) => {\n  if (!req.path.startsWith("/api")) return next();\n'
     '  if (!checkToken(req.headers.authorization)) return res.status(401).end();\n  next();\n});\n'
     'app.post("/chat", h);\n', True),
    ('app.use((req, res, next) => {\n  if (PUBLIC.includes(req.path)) return next();\n'
     '  if (!checkToken(req.headers.authorization)) return res.status(401).end();\n  next();\n});\n'
     'app.post("/chat", h);\n', False),
    ('app.use("/api", requireAuth());\napp.post("/chat", requireAuth(), h);\n', False),
])
def test_each_js_shape(tmp_path: Path, source: str, fires: bool) -> None:
    head = 'const express = require("express");\nconst app = express();\n'
    _write(tmp_path, {"s.js": head + source})
    assert bool(_found(tmp_path)) is fires, source


def test_scoped_auth_helper_reports_the_guard_and_routes() -> None:
    path = FIXTURES / "py_aiui_asgi" / "server.py"
    found = scoped_auth(path, path.read_text(encoding="utf-8"))
    assert found is not None
    assert found.guards == frozenset({("prefix", "/api/")})
    assert [r.label for r in found.routes] == ["GET /agents", "POST /sessions", "POST /run"]
    assert found.acts()
