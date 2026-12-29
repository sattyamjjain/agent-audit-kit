"""AAK-SECRET-004 on a password in a connection URL. Passwords are built at run time."""

from __future__ import annotations

import json
import random
import string
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners.secret_exposure import scan

_RANDOM = random.Random(41)
HOST = "db.example" + ".invalid"


def _made(length: int) -> str:
    """Random letters of both cases, then digits: what a console generates."""
    return "".join(_RANDOM.choice(string.ascii_letters) for _ in range(length - 3)) + "Qz7"


WORD = _made(14)


def _url(password: str = WORD, scheme: str = "postgresql", user: str = "app", host: str = HOST) -> str:
    return f"{scheme}://{user}:{password}@{host}:5432/app"


def _hits(root: Path, name: str, text: str) -> list[Finding]:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return [f for f in scan(root)[0] if f.rule_id == "AAK-SECRET-004"]


@pytest.mark.parametrize("name,text", [
    ("app.py", f'import os\nDATABASE_URL = "{_url()}"\n'),
    (".env", f"A=1\nDATABASE_URL={_url()}\n"),
    ("compose.yml", f"env:\n  DATABASE_URL: {_url()}\n"),
    (".mcp.json", '{"mcpServers":\n{"db": {"command": "node", "env": {"DATABASE_URL": "' + _url() + '"}}}}\n'),
    (".cursor/mcp.json", '{"mcpServers":\n{"db": {"command": "node", "args": ["db.js", "' + _url() + '"]}}}\n'),
])
def test_a_password_in_a_connection_url_is_reported_in_every_file(tmp_path: Path, name: str, text: str) -> None:
    (hit,) = _hits(tmp_path, name, text)
    assert hit.line_number == 2
    assert hit.evidence == "postgresql connection URL holds a literal password"


@pytest.mark.parametrize("scheme", [
    "postgres", "postgresql+asyncpg", "mysql+pymysql", "mariadb", "mongodb+srv", "redis", "rediss", "amqp", "amqps",
    "mssql+pyodbc", "clickhouse", "cockroachdb", "oracle",
])
def test_each_scheme(tmp_path: Path, scheme: str) -> None:
    assert len(_hits(tmp_path, "app.py", f'X = "{_url(scheme=scheme)}"\n')) == 1


@pytest.mark.parametrize("password", [
    "${DB_PASS}", "$DB_PASS", "{password}", "%s", "%(password)s", "<password>", "[PASSWORD]", "********", "pass...word",
    "changeme1", "your-password", "example-password", "xxxxxxxx",      # placeholders
    "postgres", "postgres123", "Postgres123!", "mysecret", "rabbitmq1",  # development defaults
    "correcthorse", "SOMEWORDS",                                       # words
    "MyTest-9912", "Password1!", "demo-Kq77",                          # demo markers
    "Kq7v9mP",                                                         # seven characters
])
def test_a_reference_placeholder_or_default_is_quiet(tmp_path: Path, password: str) -> None:
    assert _hits(tmp_path, "app.py", f'DATABASE_URL = "{_url(password)}"\n') == []


@pytest.mark.parametrize("text", [
    _url(host="localhost"), _url(host="127.0.0.1"), _url(host="host.docker.internal"), _url(host="HOST"), _url(host="postgres"), _url(host="db"),
    _url(host="${DB_HOST}"), _url(user="service", password="Service2024"), _url(scheme="https"),
    "postgresql://app@" + HOST + "/app", "postgresql://app:@" + HOST + "/app",
])
def test_a_local_host_the_users_own_name_and_other_schemes_are_quiet(tmp_path: Path, text: str) -> None:
    assert _hits(tmp_path, "app.py", f'DATABASE_URL = "{text}"\n') == []


@pytest.mark.parametrize("length,reported", [(8, True), (7, False), (256, True), (257, False)])
def test_the_length_bounds_the_limitation_states(tmp_path: Path, length: int, reported: bool) -> None:
    assert bool(_hits(tmp_path, "app.py", f'U = "{_url(_made(length))}"\n')) is reported


def test_markdown_is_not_read_and_a_line_is_reported_once(tmp_path: Path) -> None:
    assert _hits(tmp_path, "README.md", _url() + "\n") == []
    assert len(_hits(tmp_path, "app.py", f'A = "{_url()}"; B = "{_url(_made(12))}"\n')) == 1


def test_a_line_the_entropy_arm_reports_is_reported_once(tmp_path: Path) -> None:
    alphabet = string.ascii_letters + string.digits
    secret = "".join(_RANDOM.sample(alphabet, 40))
    (hit,) = _hits(tmp_path, "app.cfg", f"DB_PASSWORD_KEY=mysql://app:{secret}@{HOST}/app\n")
    assert "entropy" in hit.evidence


def test_a_url_in_a_permission_rule_stays_with_the_permission_rule(tmp_path: Path) -> None:
    settings = {"permissions": {"allow": [f"Bash(psql {_url()} -c 'select 1')"]}}
    target = tmp_path / ".claude" / "settings.json"
    target.parent.mkdir()
    target.write_text(json.dumps(settings, indent=1), encoding="utf-8")
    rules = [f.rule_id for f in scan(tmp_path)[0] if f.rule_id in ("AAK-SECRET-004", "AAK-SECRET-010")]
    assert rules == ["AAK-SECRET-010"]


def test_no_report_carries_the_password(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(f'DATABASE_URL = "{_url()}"\n', encoding="utf-8")
    result = run_scan(tmp_path)
    assert any(f.rule_id == "AAK-SECRET-004" for f in result.findings)
    assert all(WORD not in repr(vars(f)) for f in result.findings)
