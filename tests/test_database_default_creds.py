"""AAK-DB-DEFAULT-CRED-001: databases a compose file publishes with a password anyone can guess.

The table the rule reads is `agent_audit_kit/data/database_default_creds.yaml`, each row
with the image page it was read on. Compose files are built in tmp_path, so no fixture
file holds a password; the one exception is Letta's own `compose.yaml` under
tests/fixtures/cves/cve-2026-150649-letta-compose, saved unedited from the repository at
the 0.16.8 tag (the commit NVD links, 1131535716e8) and, as the negative, at 416ed3fad9
(2024-04-22), the last version before the password fallbacks were added. Upstream never
fixed the file: the repository was archived on 2026-08-16 and the archiving commit
removed it.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners import database_default_creds as db
from agent_audit_kit.scanners.database_default_creds import resolve, scan

RULE = "AAK-DB-DEFAULT-CRED-001"
LETTA = Path(__file__).parent / "fixtures" / "cves" / "cve-2026-150649-letta-compose"

LETTA_DB = """  letta_db:
    image: ankane/pgvector:v0.5.1
    environment:
      - POSTGRES_USER=${{LETTA_PG_USER:-letta}}
      - POSTGRES_PASSWORD={password}
      - POSTGRES_DB=${{LETTA_PG_DB:-letta}}
    ports:
      - "{port}"
"""


def _compose(root: Path, services: str, rel: str = "compose.yaml") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("services:\n" + services, encoding="utf-8")
    return path


def _letta(root: Path, password: str = "${LETTA_PG_PASSWORD:-letta}",
           port: str = "${LETTA_PG_PORT:-5432}:5432") -> Path:
    return _compose(root, LETTA_DB.format(password=password, port=port))


def _strong() -> str:
    """A long random password, made at run time so no source file holds one."""
    return hashlib.sha256(b"aak-db-default-cred").hexdigest()


def _found(root: Path) -> list[tuple[str, Severity, int | None]]:
    return [(f.evidence.split("`")[1], f.severity, f.line_number) for f in scan(root)[0]]


# ---- Letta's compose file (CVE-2026-150649) -------------------------------------------------


def test_letta_s_upstream_compose_file_is_critical() -> None:
    findings, scanned = scan(LETTA / "vulnerable")
    assert scanned == {"compose.yaml"}
    (finding,) = findings
    assert (finding.rule_id, finding.severity, finding.line_number) == (RULE, Severity.CRITICAL, 17)
    assert finding.evidence.startswith("service `letta_db` runs PostgreSQL (`ankane/pgvector:v0.5.1`)")
    assert "publishes port `${LETTA_PG_PORT:-5432}:5432` on every interface" in finding.evidence
    assert "its superuser `letta`" in finding.evidence
    assert "POSTGRES_PASSWORD is `${LETTA_PG_PASSWORD:-...}`" in finding.evidence
    assert "uses its fallback `letta` whenever LETTA_PG_PASSWORD is unset" in finding.evidence
    assert finding.evidence.endswith("the same as the user name")


def test_letta_s_compose_file_before_the_fallbacks_is_not_judged() -> None:
    """At 416ed3fad9 the password came from `${MEMGPT_PG_PASSWORD}`, with no fallback."""
    assert scan(LETTA / "negative") == ([], {"compose.yaml"})


def test_the_evidence_comes_through_the_redactor_whole() -> None:
    """`${LETTA_PG_PASSWORD:-letta}` reads to the redactor as an assignment of `-letta` to a
    password variable and is masked; the evidence names the fallback apart from it."""
    assert redact_evidence("`${LETTA_PG_PASSWORD:-letta}`") == "`${LETTA_PG_PASSWORD:***}`"
    (finding,) = scan(LETTA / "vulnerable")[0]
    assert "***" not in finding.evidence
    assert redact_evidence(finding.evidence) == finding.evidence


def test_the_letta_service_reports_on_its_port_line(tmp_path: Path) -> None:
    _letta(tmp_path)
    assert _found(tmp_path) == [("letta_db", Severity.CRITICAL, 9)]


@pytest.mark.parametrize("port", [
    "127.0.0.1:${LETTA_PG_PORT:-5432}:5432", "[::1]:5432:5432", "localhost:5432:5432", "${BIND:-127.0.0.1}:5432:5432",
])
def test_a_port_on_loopback_is_not_reported(tmp_path: Path, port: str) -> None:
    _letta(tmp_path, port=port)
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize("password", ["${LETTA_PG_PASSWORD}", "${LETTA_PG_PASSWORD:?set it}", "$LETTA_PG_PASSWORD"])
def test_a_password_with_no_fallback_is_not_judged(tmp_path: Path, password: str) -> None:
    _letta(tmp_path, password=password)
    assert scan(tmp_path)[0] == []


def test_a_password_file_is_not_judged(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n"
             "      POSTGRES_PASSWORD: postgres\n      POSTGRES_PASSWORD_FILE: /run/secrets/pg\n"
             "    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []


# ---- the order's cases -----------------------------------------------------------------------


def test_postgres_with_the_stock_password_is_critical(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "    ports:\n      - \"5432:5432\"\n")
    (finding,) = scan(tmp_path)[0]
    assert (finding.severity, finding.line_number) == (Severity.CRITICAL, 7)
    assert "its superuser `postgres`" in finding.evidence
    assert "POSTGRES_PASSWORD is `postgres`, the same as the user name" in finding.evidence


def test_mysql_allowed_an_empty_root_password_on_a_bare_port_is_critical(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: mysql:8.4\n    environment:\n      - MYSQL_ALLOW_EMPTY_PASSWORD=yes\n"
             "    ports:\n      - \"3306\"\n")
    (finding,) = scan(tmp_path)[0]
    assert (finding.severity, finding.line_number) == (Severity.CRITICAL, 7)
    assert "publishes port `3306` on every interface" in finding.evidence
    assert "its superuser `root`" in finding.evidence
    assert "MYSQL_ROOT_PASSWORD is not set, and MYSQL_ALLOW_EMPTY_PASSWORD is set" in finding.evidence


def test_a_mysql_app_user_named_as_its_password_is_high(tmp_path: Path) -> None:
    _compose(tmp_path, f"  db:\n    image: mysql:8.4\n    environment:\n      MYSQL_ROOT_PASSWORD: {_strong()}\n"
             "      MYSQL_USER: app\n      MYSQL_PASSWORD: app\n      MYSQL_DATABASE: shop\n    ports: ['3306:3306']\n")
    (finding,) = scan(tmp_path)[0]
    assert finding.severity is Severity.HIGH
    assert "its user `app` has a password anyone can guess: MYSQL_PASSWORD is `app`, the same as the user name" \
        in finding.evidence
    assert _strong() not in finding.evidence


def test_mongo_on_the_host_network_with_admin_admin_is_critical(tmp_path: Path) -> None:
    _compose(tmp_path, "  mongo:\n    image: mongo:8\n    network_mode: host\n    environment:\n"
             "      MONGO_INITDB_ROOT_USERNAME: admin\n      MONGO_INITDB_ROOT_PASSWORD: admin\n")
    (finding,) = scan(tmp_path)[0]
    assert (finding.severity, finding.line_number) == (Severity.CRITICAL, 4)
    assert "runs MongoDB (`mongo:8`) and runs on the host's network" in finding.evidence
    assert "its superuser `admin`" in finding.evidence


def test_a_long_random_password_is_not_reported(tmp_path: Path) -> None:
    _compose(tmp_path, f"  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: {_strong()}\n"
             "    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []


def test_an_exposed_port_alone_is_not_published(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "    expose: ['5432']\n")
    assert scan(tmp_path)[0] == []


def test_trust_is_left_to_the_pg_hba_rule(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "      POSTGRES_HOST_AUTH_METHOD: trust\n    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []
    result = run_scan(project_root=tmp_path, rules=[RULE, "AAK-PG-HBA-NOPASS-001"])
    assert {f.rule_id for f in result.findings} == {"AAK-PG-HBA-NOPASS-001"}


# ---- what makes a password guessable ---------------------------------------------------------


@pytest.mark.parametrize(("env", "why"), [
    ("POSTGRES_USER: shop\n      POSTGRES_PASSWORD: shop", "the same as the user name"),
    ("POSTGRES_USER: shop\n      POSTGRES_PASSWORD: SHOP", "the same as the user name"),
    ("POSTGRES_USER: Shop\n      POSTGRES_PASSWORD: shop", "the same as the user name"),
    ("POSTGRES_USER: shop\n      POSTGRES_DB: orders\n      POSTGRES_PASSWORD: orders", "the same as the database name"),
    ("POSTGRES_PASSWORD: ChangeMe", "a stock password on the rule's list"),
    ("POSTGRES_PASSWORD: mysecretpassword", "a stock password on the rule's list"),
    ("POSTGRES_PASSWORD: ${PG_PASSWORD-example}", "a stock password on the rule's list"),
])
def test_a_password_is_guessable_when(tmp_path: Path, env: str, why: str) -> None:
    _compose(tmp_path, f"  db:\n    image: postgres:17\n    environment:\n      {env}\n    ports: ['5432:5432']\n")
    (finding,) = scan(tmp_path)[0]
    assert finding.evidence.endswith(why)


def test_postgres_names_its_database_after_the_user_when_unset(tmp_path: Path) -> None:
    """POSTGRES_DB defaults to POSTGRES_USER, which defaults to `postgres`."""
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n      POSTGRES_USER: ''\n"
             "      POSTGRES_PASSWORD: Postgres\n    ports: ['5432:5432']\n")
    assert "its superuser `postgres`" in scan(tmp_path)[0][0].evidence


@pytest.mark.parametrize("env", [
    "POSTGRES_PASSWORD: ''",  # the image refuses to start
    "POSTGRES_PASSWORD:",  # Compose takes it from the shell
    "OTHER: x",  # no password: the image refuses to start
])
def test_postgres_without_a_decided_password_is_not_reported(tmp_path: Path, env: str) -> None:
    _compose(tmp_path, f"  db:\n    image: postgres:17\n    environment:\n      {env}\n    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize("image", ["postgres:17", "mysql:8.4"])
def test_a_list_key_with_no_value_is_taken_from_the_shell(tmp_path: Path, image: str) -> None:
    _compose(tmp_path, f"  db:\n    image: {image}\n    environment:\n      - POSTGRES_PASSWORD\n"
             "      - MYSQL_ROOT_PASSWORD\n      - MYSQL_ALLOW_EMPTY_PASSWORD=yes\n    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize(("env", "reported"), [
    ("MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'", True),
    ("MYSQL_ALLOW_EMPTY_PASSWORD: '1'", True),
    ("MYSQL_ALLOW_EMPTY_PASSWORD: 'no'", True),  # the image reads any non-empty value as on
    ("MYSQL_ALLOW_EMPTY_PASSWORD: ''", False),
    ("MYSQL_ROOT_PASSWORD: ''", False),  # the image refuses to start
    ("MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'\n      MYSQL_RANDOM_ROOT_PASSWORD: 'yes'", False),
    ("MYSQL_ROOT_PASSWORD: root\n      MYSQL_RANDOM_ROOT_PASSWORD: 'yes'", False),
    ("MYSQL_ROOT_PASSWORD: root\n      MYSQL_ROOT_HOST: localhost", False),
    ("MYSQL_ROOT_PASSWORD: root\n      MYSQL_ROOT_HOST: '%'", True),
    ("MYSQL_ROOT_PASSWORD: root\n      MYSQL_ROOT_HOST: ${ROOT_HOST}", True),
    ("MYSQL_ALLOW_EMPTY_PASSWORD: ${ALLOW}", False),
    ("MYSQL_ROOT_PASSWORD:\n      MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'", False),  # from the shell
])
def test_mysql_root(tmp_path: Path, env: str, reported: bool) -> None:
    _compose(tmp_path, f"  db:\n    image: mysql:8.4\n    environment:\n      {env}\n    ports: ['3306:3306']\n")
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize(("env", "reported"), [
    ("MYSQL_USER: app\n      MYSQL_PASSWORD: ''", False),  # no user is created
    ("MYSQL_PASSWORD: password", False),  # no user is created
    ("MYSQL_USER: app\n      MYSQL_PASSWORD: password", True),
    ("MYSQL_USER: ${APP_USER}\n      MYSQL_PASSWORD: password", True),
    ("MYSQL_USER: ${APP_USER}\n      MYSQL_PASSWORD: app", False),
])
def test_mysql_application_user(tmp_path: Path, env: str, reported: bool) -> None:
    _compose(tmp_path, f"  db:\n    image: mysql:8.4\n    environment:\n      MYSQL_ROOT_PASSWORD: {_strong()}\n"
             f"      {env}\n    ports: ['3306:3306']\n")
    findings = scan(tmp_path)[0]
    assert bool(findings) is reported
    assert all(f.severity is Severity.HIGH for f in findings)


@pytest.mark.parametrize(("env", "reported"), [
    ("MARIADB_ROOT_PASSWORD: mariadb", True),
    ("MYSQL_ROOT_PASSWORD: root", True),
    ("MARIADB_ROOT_PASSWORD: STRONG\n      MYSQL_ROOT_PASSWORD: root", False),  # MARIADB_ wins
    ("MARIADB_ROOT_PASSWORD: ''\n      MYSQL_ROOT_PASSWORD: root", True),  # an empty one does not
    ("MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: '1'", True),
    ("MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'", True),
    ("MARIADB_ROOT_PASSWORD_HASH: '*ABC'\n      MARIADB_USER: x\n      MARIADB_PASSWORD: STRONG", False),
    ("MARIADB_ROOT_PASSWORD_HASH: '*ABC'\n      MARIADB_ROOT_PASSWORD: root", False),  # the image refuses both
    ("MARIADB_ROOT_PASSWORD: STRONG\n      MARIADB_USER: shop\n      MARIADB_PASSWORD: shop\n"
     "      MARIADB_PASSWORD_HASH: '*ABC'", False),
    ("MARIADB_ROOT_PASSWORD: STRONG\n      MARIADB_USER: shop\n      MARIADB_PASSWORD: shop", True),
    ("MARIADB_ROOT_PASSWORD: STRONG\n      MARIADB_USER: shop\n      MARIADB_PASSWORD: shop\n"
     "      MARIADB_USER_HOST: localhost", False),
])
def test_mariadb_reads_its_own_names_first(tmp_path: Path, env: str, reported: bool) -> None:
    env = env.replace("STRONG", _strong())
    _compose(tmp_path, f"  db:\n    image: mariadb:11.8\n    environment:\n      {env}\n    ports: ['3306:3306']\n")
    assert bool(scan(tmp_path)[0]) is reported


def test_a_service_weak_for_both_accounts_is_reported_once_for_root(tmp_path: Path) -> None:
    _compose(tmp_path, "  db:\n    image: mysql:8.4\n    environment:\n      MYSQL_ROOT_PASSWORD: root\n"
             "      MYSQL_USER: app\n      MYSQL_PASSWORD: app\n    ports: ['3306:3306']\n")
    assert _found(tmp_path) == [("db", Severity.CRITICAL, 8)]


@pytest.mark.parametrize(("env", "reported"), [
    ("MONGO_INITDB_ROOT_USERNAME: root\n      MONGO_INITDB_ROOT_PASSWORD: example", True),
    ("MONGO_INITDB_ROOT_USERNAME: root\n      MONGO_INITDB_ROOT_PASSWORD: ''", False),
    ("MONGO_INITDB_ROOT_PASSWORD: example", False),  # no root user: authentication is off
    ("MONGO_INITDB_ROOT_USERNAME: root\n      MONGO_INITDB_ROOT_PASSWORD_FILE: /run/secrets/m", False),
])
def test_mongo_root(tmp_path: Path, env: str, reported: bool) -> None:
    _compose(tmp_path, f"  m:\n    image: mongo:8\n    environment:\n      {env}\n    ports: ['27017:27017']\n")
    assert bool(scan(tmp_path)[0]) is reported


# ---- images ----------------------------------------------------------------------------------


@pytest.mark.parametrize("image", [
    "postgres", "postgres:17-alpine", "library/postgres:17", "docker.io/library/postgres:17",
    "registry.example:5000/postgres:17", "public.ecr.aws/docker/library/postgres:17",
    "postgres@sha256:" + "a" * 64, "pgvector/pgvector:pg17", "ghcr.io/pgvector/pgvector:pg17",
    "timescale/timescaledb:latest-pg17", "timescale/timescaledb-ha:pg17", "postgis/postgis:17-3.5",
    "${PG_IMAGE:-postgres}:17",
])
def test_an_image_matches_by_repository(tmp_path: Path, image: str) -> None:
    _compose(tmp_path, f"  db:\n    image: {image}\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "    ports: ['5432:5432']\n")
    assert [name for name, _, _ in _found(tmp_path)] == ["db"]


@pytest.mark.parametrize("image", ["supabase/postgres:15", "bitnami/postgresql:17", "example/mysql", "${IMAGE}"])
def test_another_image_is_not_recognised(tmp_path: Path, image: str) -> None:
    """Limitation: only the images in the table, by repository."""
    _compose(tmp_path, f"  db:\n    image: {image}\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "      MYSQL_ROOT_PASSWORD: root\n    ports: ['5432:5432']\n")
    assert scan(tmp_path)[0] == []


# ---- Compose interpolation -------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "value"), [
    ("letta", "letta"),
    ("${A:-letta}", "letta"),
    ("${A-letta}", "letta"),
    ("${A:-}", ""),
    ("pre${A:-x}post", "prexpost"),
    ("${A:-${B:-deep}}", "deep"),
    ("$$letta", "$letta"),
    ("cost $5", "cost $5"),
    ("${A}", None),
    ("$A", None),
    ("${A:?message}", None),
    ("${A?message}", None),
    ("${A:+x}", None),
    ("${A:-x", None),
    ("${A:-${B}}", None),
])
def test_resolve_reads_a_value_as_compose_does_with_nothing_set(raw: str, value: str | None) -> None:
    assert resolve(raw) == value


def test_fallbacks_nested_past_the_cap_are_not_judged() -> None:
    """Limitation: fallbacks nested more than `MAX_FALLBACK_NESTING` deep."""
    cap = db.MAX_FALLBACK_NESTING
    assert cap == 8
    assert resolve("${A:-" * cap + "x" + "}" * cap) == "x"
    assert resolve("${A:-" * (cap + 1) + "x" + "}" * (cap + 1)) is None


# ---- limitations -----------------------------------------------------------------------------


def test_env_files_merge_keys_and_kubernetes_manifests_are_not_read(tmp_path: Path) -> None:
    """Limitation: `env_file` and `.env` files, a merge key in `environment`, Kubernetes."""
    (tmp_path / "db.env").write_text("POSTGRES_PASSWORD=postgres\n", encoding="utf-8")
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "pg.yaml").write_text(
        "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - image: postgres:17\n"
        "          env:\n            - name: POSTGRES_PASSWORD\n              value: postgres\n", encoding="utf-8")
    path = tmp_path / "compose.yaml"
    path.write_text("x-db: &db\n  POSTGRES_PASSWORD: postgres\nservices:\n"
                    "  a:\n    image: postgres:17\n    env_file: db.env\n    ports: ['5432:5432']\n"
                    "  b:\n    image: postgres:17\n    environment:\n      <<: *db\n    ports: ['5433:5432']\n",
                    encoding="utf-8")
    assert scan(tmp_path)[0] == []


def test_an_init_script_that_changes_the_password_is_not_read(tmp_path: Path) -> None:
    """Limitation: the service is still reported."""
    (tmp_path / "init.sql").write_text("ALTER USER postgres PASSWORD 'other';\n", encoding="utf-8")
    _compose(tmp_path, "  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
             "    volumes:\n      - ./init.sql:/docker-entrypoint-initdb.d/init.sql\n    ports: ['5432:5432']\n")
    assert len(scan(tmp_path)[0]) == 1


# ---- the table and the engine ----------------------------------------------------------------


def test_every_row_of_the_table_names_its_page_and_accounts() -> None:
    import yaml

    raw = yaml.safe_load(db._TABLE.read_text(encoding="utf-8"))
    assert raw["schemaVersion"] == "database-default-creds-v1"
    assert [row["name"] for row in raw["engines"]] == ["PostgreSQL", "MySQL", "MariaDB", "MongoDB"]
    for row in raw["engines"]:
        assert row["url"].startswith("https://") and row["accounts"]
        for image in row["images"]:
            assert "/" not in image or image in row.get("image_docs", {}), image
    table = db.table()
    assert {"postgres", "password", "changeme", "secret", "admin", "root", "example", "test",
            "mysecretpassword", "mysql", "mariadb", "mongo"} <= table.weak_passwords
    assert all(a.password_vars for e in table.engines for a in e.accounts)


def test_invalid_yaml_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text("services: [postgres\n", encoding="utf-8")
    assert scan(tmp_path)[0] == []


def test_a_workflow_s_job_services_are_not_a_compose_file(tmp_path: Path) -> None:
    """GitHub Actions service containers sit under `jobs.<id>.services`, not at the top."""
    _compose(tmp_path, "", rel=".github/workflows/ci.yml")
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  t:\n    services:\n      postgres:\n        image: postgres:17\n        env:\n"
        "          POSTGRES_PASSWORD: postgres\n        ports: ['5432:5432']\n", encoding="utf-8")
    assert scan(tmp_path)[0] == []


def test_the_engine_runs_the_scanner() -> None:
    result = run_scan(project_root=LETTA / "vulnerable", rules=[RULE])
    assert [(f.rule_id, f.severity) for f in result.findings] == [(RULE, Severity.CRITICAL)]
