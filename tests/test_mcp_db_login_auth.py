"""AAK-MCP-DB-LOGIN-AUTH-001, AAK-PG-HBA-NOPASS-001 and AAK-MCP-AIDB-CVE-2026-141488-001.

CVE-2026-141488 (AIDB 7.7.0 to 7.8.0, CWE-305): the AIDB MCP endpoint (edb-endpoints) logged
each MCP caller into Postgres with the HTTP Basic credentials it sent, over the local socket, so a
pg_hba.conf `peer`, `trust` or `ident` line admitted any password (EDB's advisory, read on
2026-12-04). On main 01c877c the shape scanned with AAK-MCP-001, AAK-MCP-ATTEST-001,
AAK-TRANSPORT-001 and AAK-MCP-016 only: nothing on the authentication design or on pg_hba.conf,
and nothing on an AIDB version.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.mcp_db_login_auth import scan

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_db_login_auth"
LOGIN = "AAK-MCP-DB-LOGIN-AUTH-001"
HBA = "AAK-PG-HBA-NOPASS-001"
AIDB = "AAK-MCP-AIDB-CVE-2026-141488-001"
OURS = (LOGIN, HBA, AIDB)


def _found(root: Path) -> list[tuple[str, Severity, str, int | None, str]]:
    return [(f.rule_id, f.severity, f.file_path, f.line_number, f.evidence)
            for f in scan(root)[0] if f.rule_id in OURS]


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


_FASTAPI = "import base64\nimport os\n\nimport psycopg\nfrom fastapi import FastAPI, HTTPException, Request\n\napp = FastAPI()\n\n\n"


# ---- the registry -----------------------------------------------------------------------


def test_the_three_rules() -> None:
    assert (RULES[LOGIN].severity, RULES[LOGIN].category.value) == (Severity.HIGH, "taint-analysis")
    assert (RULES[HBA].severity, RULES[HBA].category.value) == (Severity.CRITICAL, "trust-boundary")
    assert (RULES[AIDB].severity, RULES[AIDB].category.value) == (Severity.CRITICAL, "supply-chain")
    for rule_id in OURS:
        assert RULES[rule_id].cve_references == ["CVE-2026-141488"] and RULES[rule_id].limitations
    assert RULES[HBA].owasp_mcp_references == []   # a database file, not an MCP surface


# ---- the order's fixtures ---------------------------------------------------------------


def test_the_edb_shape_reports_the_login_and_both_hba_lines_critical() -> None:
    found = _found(FIXTURES / "fx_edb")
    assert [(r, s, p, line) for r, s, p, line, _ in found] == [
        (LOGIN, Severity.CRITICAL, "mcp_endpoint.py", 23),
        (HBA, Severity.CRITICAL, "pg_hba.conf", 2),
        (HBA, Severity.CRITICAL, "pg_hba.conf", 3),
    ]
    login = found[0][4]
    assert "line 11 reads the request header `authorization`" in login
    assert "line 23 opens a database connection with it (`psycopg.connect`)" in login
    assert "a failed connect answers 401 at line 24" in login and "pg_hba.conf:2 skips the password" in login
    assert all("mcp_endpoint.py:23 lets the database decide" in e for *_, e in found[1:])


@pytest.mark.parametrize("case", ["checked_hash", "hba_scram", "aidb_790"])
def test_the_order_negatives_are_silent(case: str) -> None:
    assert _found(FIXTURES / case) == []


def test_compose_host_auth_trust_and_aidb_7_8_0_fire() -> None:
    assert [(r, s, p, line) for r, s, p, line, _ in _found(FIXTURES / "compose_trust")] == [
        (HBA, Severity.CRITICAL, "docker-compose.yml", 6)]
    (aidb,) = _found(FIXTURES / "aidb_780")
    assert aidb[:4] == (AIDB, Severity.CRITICAL, "migrations/001_aidb.sql", 3)
    assert "`aidb` extension 7.8.0" in aidb[4] and "off by default" in aidb[4]


def test_the_engine_runs_the_scanner() -> None:
    rules = {f.rule_id for f in run_scan(FIXTURES / "fx_edb").findings}
    assert {LOGIN, HBA} <= rules


# ---- AAK-MCP-DB-LOGIN-AUTH-001 -----------------------------------------------------------


@pytest.mark.parametrize("source", [
    # Flask's request.authorization
    "import psycopg2\nfrom flask import request\n\n\ndef handle():\n"
    "    auth = request.authorization\n"
    "    conn = psycopg2.connect(dbname='app', user=auth.username, password=auth.password)\n"
    "    return conn\n",
    # a FastAPI HTTPBasicCredentials parameter, asyncpg
    "import asyncpg\nfrom fastapi import Depends\nfrom fastapi.security import HTTPBasic, HTTPBasicCredentials\n\n"
    "security = HTTPBasic()\n\n\nasync def handle(credentials: HTTPBasicCredentials = Depends(security)):\n"
    "    return await asyncpg.connect(user=credentials.username, password=credentials.password)\n",
    # an HTTPBasic dependency with no annotation, a pool
    "import asyncpg\nfrom fastapi import Depends\nfrom fastapi.security import HTTPBasic\n\n"
    "security = HTTPBasic()\n\n\nasync def handle(creds=Depends(security)):\n"
    "    return await asyncpg.create_pool(user=creds.username, password=creds.password)\n",
    # body fields into a SQLAlchemy URL
    "from sqlalchemy import create_engine\n\n\nasync def handle(request):\n"
    "    body = await request.json()\n"
    "    url = f\"postgresql+psycopg://{body['user']}:{body['password']}@/app\"\n"
    "    return create_engine(url)\n",
    # a conninfo string for a pool, from the header by `.get`
    "import base64\nfrom psycopg_pool import ConnectionPool\n\n\ndef handle(request):\n"
    "    user, password = base64.b64decode(request.headers['Authorization'][6:]).decode().split(':', 1)\n"
    "    return ConnectionPool(conninfo=f'user={user} password={password} dbname=app')\n",
    # a driver imported under another name
    "import psycopg as pg\n\n\ndef handle(req):\n"
    "    user, _, password = req.headers.get('authorization', '').partition(':')\n"
    "    return pg.connect(user=user, password=password)\n",
])
def test_request_credentials_that_open_the_connection_are_reported_high(tmp_path: Path, source: str) -> None:
    _write(tmp_path, {"server.py": source})
    found = _found(tmp_path)
    assert [(r, s) for r, s, *_ in found] == [(LOGIN, Severity.HIGH)], source


def test_a_same_file_helper_that_connects_is_followed(tmp_path: Path) -> None:
    _write(tmp_path, {"server.py": _FASTAPI + (
        "def open_conn(user, password):\n"
        "    return psycopg.connect(host='/run/postgresql', user=user, password=password)\n\n\n"
        "@app.post('/mcp')\nasync def mcp(request: Request):\n"
        "    user, _, password = base64.b64decode(request.headers['authorization'][6:]).decode().partition(':')\n"
        "    return open_conn(user, password)\n")})
    ((rule, severity, path, line, evidence),) = _found(tmp_path)
    assert (rule, severity, path, line) == (LOGIN, Severity.HIGH, "server.py", 11)
    assert "called from line 17" in evidence and "a failed connect ends the request" in evidence


@pytest.mark.parametrize("body", [
    # credentials from the environment
    "    return psycopg.connect(user=os.environ['PGUSER'], password=os.environ['PGPASSWORD'])\n",
    # a verifier call on the credential first
    "    user, _, password = base64.b64decode(request.headers['authorization'][6:]).decode().partition(':')\n"
    "    if not verify_password(user, password):\n        raise HTTPException(status_code=401)\n"
    "    return psycopg.connect(user=user, password=password)\n",
    # a comparison first
    "    password = request.headers.get('x-password')\n"
    "    if password != os.environ['EXPECTED']:\n        raise HTTPException(status_code=401)\n"
    "    return psycopg.connect(user='app', password=password)\n",
    # the bearer token checked, the server's own role connects
    "    claims = jwt.decode(request.headers['authorization'][7:], KEY, algorithms=['RS256'])\n"
    "    return psycopg.connect(user='mcp_agent', password=os.environ['PGPASSWORD']), claims\n",
    # a header that never reaches the connect
    "    trace = request.headers.get('x-trace-id')\n"
    "    print(trace)\n    return psycopg.connect(user='app', password=os.environ['PGPASSWORD'])\n",
])
def test_a_checked_credential_or_the_servers_own_role_is_silent(tmp_path: Path, body: str) -> None:
    _write(tmp_path, {"server.py": _FASTAPI + "import jwt\nKEY = 'k'\n\n\nasync def mcp(request: Request):\n" + body})
    assert _found(tmp_path) == [], body


def test_a_test_file_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, {"tests/test_server.py": "import psycopg\n\n\ndef test_it(request):\n"
                      "    psycopg.connect(password=request.headers['authorization'])\n"})
    assert _found(tmp_path) == []


# ---- AAK-PG-HBA-NOPASS-001 -------------------------------------------------------------------


@pytest.mark.parametrize(("line", "severity"), [
    ("host    all all 0.0.0.0/0       trust", Severity.CRITICAL),
    ("hostssl all all ::/0            trust", Severity.CRITICAL),
    ("host    all all 192.168.0.0 255.255.0.0 trust", Severity.CRITICAL),
    ("host    all all samenet         trust", Severity.CRITICAL),
    ("host    all all db.example.com  trust", Severity.CRITICAL),
    ("host    all all 127.0.0.1 255.255.255.255 trust", Severity.HIGH),
    ("host    all all ::1/128         trust", Severity.HIGH),
    ("host    all all localhost       trust", Severity.HIGH),
    ("local   all all                 trust", Severity.HIGH),
    ("local   all postgres            peer", Severity.MEDIUM),
    ('host    "my db" "app user" 10.0.0.0/8 ident', Severity.MEDIUM),
])
def test_each_password_free_method(tmp_path: Path, line: str, severity: Severity) -> None:
    _write(tmp_path, {"pg_hba.conf": f"# TYPE DATABASE USER ADDRESS METHOD\n{line}  # a comment\n"})
    assert [(r, s, ln) for r, s, _, ln, _ in _found(tmp_path)] == [(HBA, severity, 2)], line


@pytest.mark.parametrize("line", [
    "host all all 0.0.0.0/0 scram-sha-256", "local all all md5", "host all all 0.0.0.0/0 reject",
    "hostssl all all 0.0.0.0/0 cert", "# host all all 0.0.0.0/0 trust", "local all all ldap ldapserver=x",
])
def test_password_methods_and_comments_are_silent(tmp_path: Path, line: str) -> None:
    _write(tmp_path, {"pg_hba.conf": line + "\n"})
    assert _found(tmp_path) == []


def test_a_continuation_and_an_include(tmp_path: Path) -> None:
    _write(tmp_path, {"conf/pg_hba_prod.conf": "include_dir hba.d\nhost all all \\\n  0.0.0.0/0 trust\n"})
    ((rule, severity, path, line, evidence),) = _found(tmp_path)
    assert (rule, severity, path, line) == (HBA, Severity.CRITICAL, "conf/pg_hba_prod.conf", 2)
    assert "include at line 1 not followed" in evidence


def test_operator_values_files(tmp_path: Path) -> None:
    _write(tmp_path, {
        "cnpg/cluster.yaml": "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nspec:\n  postgresql:\n"
                            "    pg_hba:\n      - host all all 10.0.0.0/8 scram-sha-256\n      - local all app peer\n",
        "charts/values.yaml": "primary:\n  pgHbaConfiguration: |-\n    local all all trust\n"
                              "    host all all 0.0.0.0/0 trust\n",
    })
    assert [(p, ln, s) for _, s, p, ln, _ in _found(tmp_path)] == [
        ("charts/values.yaml", 3, Severity.HIGH),
        ("charts/values.yaml", 4, Severity.CRITICAL),
        ("cnpg/cluster.yaml", 7, Severity.MEDIUM),
    ]


def test_host_auth_method_trust_in_a_dockerfile_and_an_env_file(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM postgres:17\nENV POSTGRES_HOST_AUTH_METHOD trust\n",
                      "compose.yaml": "services:\n  db:\n    environment:\n"
                                      "      # - POSTGRES_HOST_AUTH_METHOD=trust\n      - POSTGRES_HOST_AUTH_METHOD=md5\n"})
    # an .env file is built here: staging one named .env is refused by the repository's hooks
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=x\nPOSTGRES_HOST_AUTH_METHOD=trust\n", encoding="utf-8")
    assert sorted((p, ln) for _, _, p, ln, _ in _found(tmp_path)) == [(".env", 2), ("Dockerfile", 2)]


# ---- AAK-MCP-AIDB-CVE-2026-141488-001 ----------------------------------------------------


@pytest.mark.parametrize(("sql", "severity"), [
    ("CREATE EXTENSION aidb VERSION '7.7.0';", Severity.CRITICAL),
    ('CREATE EXTENSION IF NOT EXISTS "aidb" WITH SCHEMA ai VERSION "7.8.0" CASCADE;', Severity.CRITICAL),
    ("ALTER EXTENSION aidb UPDATE TO '7.8.0';", Severity.CRITICAL),
    ("CREATE EXTENSION aidb CASCADE;", Severity.MEDIUM),
    ("CREATE EXTENSION aidb VERSION '7.8.0';\nALTER EXTENSION aidb UPDATE;", Severity.MEDIUM),
    ("CREATE EXTENSION aidb VERSION '7.6.0';", None),
    ("CREATE EXTENSION aidb VERSION '7.9.0';", None),
    ("CREATE EXTENSION aidb VERSION '7.10.0';", None),
    ("CREATE EXTENSION aidb VERSION '7.8.0';\nALTER EXTENSION aidb UPDATE TO '7.9.0';", None),
    ("-- CREATE EXTENSION aidb VERSION '7.8.0';\nCREATE EXTENSION vector;", None),
    ("CREATE EXTENSION aidbx VERSION '7.8.0';", None),
])
def test_the_aidb_version_a_sql_file_states(tmp_path: Path, sql: str, severity: Severity | None) -> None:
    _write(tmp_path, {"db/init.sql": sql + "\n"})
    assert [s for r, s, *_ in _found(tmp_path)] == ([severity] if severity else []), sql


def test_a_migration_and_the_package_names(tmp_path: Path) -> None:
    _write(tmp_path, {
        "alembic/versions/0001_aidb.py": "from alembic import op\n\n\ndef upgrade():\n"
                                         "    op.execute(\"CREATE EXTENSION aidb VERSION '7.8.0'\")\n",
        "Dockerfile": "FROM debian:12\nRUN apt-get install -y edb-as17-aidb=7.8.0-1.bookworm edb-as17-server\n",
        "install.sh": "sudo dnf install -y edb-pg16-aidb-7.9.0-1.el9\n",
        "image/Dockerfile": "FROM rockylinux:9\nRUN dnf install -y edb-postgresextended-18-aidb\n",
        "app/models.py": "AIDB = \"CREATE EXTENSION aidb VERSION '7.8.0'\"  # not a migration\n",
    })
    assert [(p, ln, s) for _, s, p, ln, _ in _found(tmp_path)] == [
        ("Dockerfile", 2, Severity.CRITICAL),
        ("alembic/versions/0001_aidb.py", 5, Severity.CRITICAL),
        ("image/Dockerfile", 2, Severity.MEDIUM),
    ]


@pytest.mark.parametrize(("conf", "versioned", "unversioned", "says"), [
    ("edb.endpoints_mcp_enabled = on\n", Severity.CRITICAL, Severity.MEDIUM, "turns that endpoint on"),
    ("edb.endpoints_mcp_enabled = 'off'\n", Severity.MEDIUM, None, "keeps that endpoint off"),
    ("# edb.endpoints_mcp_enabled = on\n", Severity.CRITICAL, Severity.MEDIUM, "off by default"),
])
def test_the_endpoint_setting(tmp_path: Path, conf: str, versioned: Severity, unversioned: Severity | None,
                              says: str) -> None:
    root = _write(tmp_path / "v", {"postgresql.conf": conf, "init.sql": "CREATE EXTENSION aidb VERSION '7.8.0';\n"})
    ((_, severity, _, _, evidence),) = _found(root)
    assert severity is versioned and says in evidence
    root = _write(tmp_path / "u", {"postgresql.conf": conf, "init.sql": "CREATE EXTENSION aidb;\n"})
    assert [s for _, s, *_ in _found(root)] == ([unversioned] if unversioned else [])


def test_alter_system_turns_the_endpoint_on(tmp_path: Path) -> None:
    _write(tmp_path, {"init.sql": "CREATE EXTENSION aidb VERSION '7.7.0';\n"
                                  "ALTER SYSTEM SET edb.endpoints_mcp_enabled TO on;\n"})
    ((_, severity, _, _, evidence),) = _found(tmp_path)
    assert severity is Severity.CRITICAL and "init.sql:2 turns that endpoint on" in evidence
