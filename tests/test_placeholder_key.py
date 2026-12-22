"""AAK-AUTH-PLACEHOLDER-KEY-001: server keys that fall back to a placeholder anyone can read.

The Agenta trees below are written from the four lines CVE-2026-155908 turns on, read at
Agenta's v0.133.1 and v0.133.2 tags; no Agenta file is vendored. Env files whose names
start with `.env` are written at run time, since the repository refuses to commit one.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import placeholder_key
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, PLACEHOLDER_SECRET_WORDS, SOURCE_MAX_BYTES

RULE = "AAK-AUTH-PLACEHOLDER-KEY-001"

AGENTA_V0_133_1 = (
    "import os\n\n\n"
    "class AgentaConfig(BaseModel):\n"
    '    auth_key: str = os.getenv("AGENTA_AUTH_KEY") or "replace-me"\n'
    '    crypt_key: str = os.getenv("AGENTA_CRYPT_KEY") or "replace-me"\n'
)
# v0.133.2 changed both lines to `or ""`; the inline fallback that seeds the advisory
# lock stays, inside an expression whose name is no key's.
AGENTA_V0_133_2 = (
    "import hashlib\nimport os\n\n\n"
    "class AgentaConfig(BaseModel):\n"
    '    auth_key: str = os.getenv("AGENTA_AUTH_KEY") or ""\n'
    '    crypt_key: str = os.getenv("AGENTA_CRYPT_KEY") or ""\n\n\n'
    "class PostgresConfig(BaseModel):\n"
    "    advisory_lock: int = int.from_bytes(\n"
    '        hashlib.blake2b((os.getenv("AGENTA_AUTH_KEY") or "replace-me").encode(), digest_size=8).digest(),\n'
    '        "big",\n'
    "    )\n"
)
COMPOSE = (
    "services:\n"
    "  api:\n"
    "    image: ghcr.io/agenta-ai/${AGENTA_API_IMAGE_NAME:-agenta-api}:${AGENTA_API_IMAGE_TAG:-latest}\n"
    "    env_file:\n"
    "      - ${ENV_FILE:-./.env.oss.gh}\n"
    "  traefik:\n"
    "    image: traefik:v3\n"
    "    ports:\n"
    "      - PORT\n"
)
EXPOSED = '"${TRAEFIK_PORT:-80}:80"'
LOOPBACK = '"127.0.0.1:${TRAEFIK_PORT:-80}:80"'
ENV_FILE = "# Agenta - Secrets\nAGENTA_LICENSE=oss\nAGENTA_AUTH_KEY=replace-me\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))  # exact bytes: Windows text mode would write CRLF and move the size caps


def _found(root: Path) -> list[tuple[str, int | None, Severity]]:
    findings, _ = placeholder_key.scan(root)
    assert all(f.rule_id == RULE for f in findings)
    return [(f.file_path, f.line_number, f.severity) for f in findings]


def _py(tmp_path: Path, line: str, name: str = "settings.py") -> list[tuple[str, int | None, Severity]]:
    _write(tmp_path, {name: f"import os\n\n{line}\n"})
    return _found(tmp_path)


# ---- the Python arm -------------------------------------------------------------------


def test_agenta_v0_133_1s_auth_key_is_critical(tmp_path: Path) -> None:
    _write(tmp_path, {"api/oss/src/utils/env.py": AGENTA_V0_133_1})
    assert _found(tmp_path) == [("api/oss/src/utils/env.py", 5, Severity.CRITICAL)]


def test_agenta_v0_133_2s_env_py_is_silent(tmp_path: Path) -> None:
    _write(tmp_path, {"api/oss/src/utils/env.py": AGENTA_V0_133_2})
    assert _found(tmp_path) == []


@pytest.mark.parametrize(("line", "severity"), [
    ('API_TOKEN = os.environ.get("API_TOKEN", "changeme")', Severity.HIGH),
    ('API_TOKEN = os.getenv("API_TOKEN", default="your-secret-here")', Severity.HIGH),
    ('API_TOKEN = os.environ.get("API_TOKEN", default="your-token-here")', Severity.HIGH),
    ('SECRET_KEY = os.getenv("SECRET_KEY") or "Change-This"', Severity.HIGH),
    ('ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD") or "changeme"', Severity.CRITICAL),
    ('ROOT_PASSWORD = os.getenv("ROOT_PASSWORD") or "change_me"', Severity.CRITICAL),
    ('MASTER_TOKEN = os.getenv("MASTER_TOKEN") or "replaceme"', Severity.CRITICAL),
    ('AUTH_TOKEN: str = os.getenv("AUTH_TOKEN") or " REPLACE-ME "', Severity.CRITICAL),
    ('API_KEY = os.getenv("API_KEY") or os.environ.get("LEGACY_API_KEY") or "placeholder"', Severity.HIGH),
    ('settings.api_key = os.getenv("API_KEY") or "your-key-here"', Severity.HIGH),
])
def test_a_secret_named_fallback_to_a_placeholder_is_reported(
        tmp_path: Path, line: str, severity: Severity) -> None:
    assert _py(tmp_path, line) == [("settings.py", 3, severity)]


def test_getenv_and_environ_imported_bare_count(tmp_path: Path) -> None:
    _write(tmp_path, {"settings.py": (
        "from os import environ, getenv\n"
        'API_TOKEN = getenv("API_TOKEN") or "changeme"\n'
        'SECRET_KEY = environ.get("SECRET_KEY", "replace-me")\n')})
    assert _found(tmp_path) == [("settings.py", 2, Severity.HIGH), ("settings.py", 3, Severity.HIGH)]


@pytest.mark.parametrize("line", [
    'SECRET_KEY = os.getenv("SECRET_KEY") or ""',
    'SECRET_KEY = os.environ["SECRET_KEY"]',
    'SECRET_KEY = os.getenv("SECRET_KEY")',
    'LOG_LEVEL = os.getenv("L") or "changeme"',
    'crypt_key = os.getenv("AGENTA_CRYPT_KEY") or "replace-me"',
    'SECRET_KEY = os.getenv("SECRET_KEY") or "secret"',
    'SECRET_KEY = os.getenv("SECRET_KEY", "password")',
    'SECRET_KEY = os.getenv("SECRET_KEY") or "replace-me-with-a-real-key"',
    'SECRET_KEY = os.getenv("SECRET_KEY") or "insecure-default"',
    'SECRET_KEY = "replace-me" or os.getenv("SECRET_KEY")',
    'SECRET_KEY = os.getenv("SECRET_KEY") and "changeme"',
    'SECRET_KEY = read_secret("SECRET_KEY") or "replace-me"',
    'SECRET_KEY = os.getenv("SECRET_KEY", "x") or "replace-me" if DEBUG else None',
    'SECRET_KEY = config.os.environ.get("SECRET_KEY", "replace-me")',
])
def test_what_the_python_arm_leaves_alone(tmp_path: Path, line: str) -> None:
    assert _py(tmp_path, line) == []


def test_module_level_blocks_and_nested_classes_are_read_and_functions_are_not(tmp_path: Path) -> None:
    _write(tmp_path, {"settings.py": (
        "import os\n"
        "try:\n"
        '    API_TOKEN = os.getenv("API_TOKEN") or "changeme"\n'
        "except ImportError:\n"
        '    API_TOKEN = os.getenv("API_TOKEN", "replace-me")\n'
        "if DEBUG:\n"
        '    SECRET_KEY = os.getenv("SECRET_KEY") or "changeme"\n'
        "else:\n"
        "    with open('x') as f:\n"
        '        SECRET_KEY = os.getenv("SECRET_KEY") or "changeme"\n'
        "class Outer:\n"
        "    class Config:\n"
        '        auth_key = os.getenv("AUTH_KEY") or "changeme"\n'
        "def make():\n"
        '    API_TOKEN = os.getenv("API_TOKEN") or "changeme"\n'
        "    class Inner:\n"
        '        auth_key = os.getenv("AUTH_KEY") or "changeme"\n'
        "async def amake():\n"
        '    API_TOKEN = os.getenv("API_TOKEN") or "changeme"\n')})
    assert _found(tmp_path) == [
        ("settings.py", 3, Severity.HIGH), ("settings.py", 5, Severity.HIGH), ("settings.py", 7, Severity.HIGH),
        ("settings.py", 10, Severity.HIGH), ("settings.py", 13, Severity.CRITICAL),
    ]


def test_the_evidence_names_the_key_the_variable_and_the_placeholder(tmp_path: Path) -> None:
    _write(tmp_path, {"api/oss/src/utils/env.py": AGENTA_V0_133_1, "t.py": (
        "import os\nAPI_TOKEN = os.environ.get('API_TOKEN', 'changeme')\n"
        "API_KEY = os.getenv('A_KEY') or os.getenv(name) or 'replace-me'\n")})
    findings, _ = placeholder_key.scan(tmp_path)
    shown = {f.file_path + f":{f.line_number}": f.evidence for f in findings}
    assert shown == {
        "api/oss/src/utils/env.py:5": (
            "`AgentaConfig.auth_key` falls back to the placeholder `replace-me` whenever `AGENTA_AUTH_KEY` "
            "is unset or empty, so the server runs with a key printed in its own source"),
        "t.py:2": (
            "`API_TOKEN` falls back to the placeholder `changeme` whenever `API_TOKEN` is unset, so the "
            "server runs with a key printed in its own source"),
        "t.py:3": (
            "`API_KEY` falls back to the placeholder `replace-me` whenever `A_KEY` or the variable it reads "
            "are each unset or empty, so the server runs with a key printed in its own source"),
    }
    for evidence in shown.values():
        assert redact_evidence(evidence) == evidence


def test_no_mcp_word_is_needed_and_the_word_list_is_the_shared_one() -> None:
    assert "mcp" not in AGENTA_V0_133_1.lower()
    assert PLACEHOLDER_SECRET_WORDS == {
        "replace-me", "replace_me", "replaceme", "change-me", "change_me", "changeme", "change-this",
        "changethis", "your-secret-here", "your_secret_here", "your-key-here", "your-token-here",
        "your-secure-api-key-here", "placeholder",
    }
    assert not {"secret", "password", "admin", "test", ""} & PLACEHOLDER_SECRET_WORDS


@pytest.mark.parametrize("word", sorted(PLACEHOLDER_SECRET_WORDS))
def test_every_word_on_the_list_is_reported(tmp_path: Path, word: str) -> None:
    assert _py(tmp_path, f'API_TOKEN = os.getenv("API_TOKEN") or "{word.upper()}"') == [
        ("settings.py", 3, Severity.HIGH)]


def test_a_python_file_over_the_source_cap_is_not_read(tmp_path: Path) -> None:
    line = 'AUTH_KEY = os.getenv("AUTH_KEY") or "replace-me"\n'
    pad = SOURCE_MAX_BYTES - len(line)
    _write(tmp_path, {"at.py": line + "#" * (pad - 1) + "\n", "over.py": line + "#" * pad + "\n"})
    assert (tmp_path / "at.py").stat().st_size == SOURCE_MAX_BYTES
    assert (tmp_path / "over.py").stat().st_size == SOURCE_MAX_BYTES + 1
    assert _found(tmp_path) == [("at.py", 1, Severity.CRITICAL)]


def test_a_python_file_that_does_not_parse_is_skipped(tmp_path: Path) -> None:
    _write(tmp_path, {"bad.py": 'AUTH_KEY = os.getenv("AUTH_KEY") or "replace-me"\ndef (:\n'})
    assert _found(tmp_path) == []


# ---- the deploy arm -------------------------------------------------------------------


def _agenta_deploy(root: Path, port: str = EXPOSED, env_text: str = ENV_FILE) -> None:
    _write(root, {"hosting/docker-compose/oss/docker-compose.gh.yml": COMPOSE.replace("PORT", port)})
    (root / "hosting/docker-compose/oss/.env.oss.gh").write_text(env_text, encoding="utf-8")


def test_an_env_file_a_compose_file_loads_is_read_and_critical_when_a_port_is_published(tmp_path: Path) -> None:
    _agenta_deploy(tmp_path)
    findings, scanned = placeholder_key.scan(tmp_path)
    assert [(f.file_path, f.line_number, f.severity) for f in findings] == [
        ("hosting/docker-compose/oss/.env.oss.gh", 3, Severity.CRITICAL)]
    assert findings[0].evidence == (
        "`AGENTA_AUTH_KEY` is `replace-me`, a placeholder anyone can read, and service `api` in "
        "`hosting/docker-compose/oss/docker-compose.gh.yml` loads this file through `env_file`; service "
        "`traefik` there publishes port `${TRAEFIK_PORT:-80}:80` on every interface")
    assert redact_evidence(findings[0].evidence) == findings[0].evidence
    assert findings[0].related_locations == [{
        "file_path": "hosting/docker-compose/oss/docker-compose.gh.yml", "line_number": 5,
        "message": "service `api` loads it"}]
    assert scanned == {"hosting/docker-compose/oss/docker-compose.gh.yml", "hosting/docker-compose/oss/.env.oss.gh"}


def test_the_same_with_only_loopback_ports_is_high(tmp_path: Path) -> None:
    _agenta_deploy(tmp_path, LOOPBACK)
    findings, _ = placeholder_key.scan(tmp_path)
    assert [(f.line_number, f.severity) for f in findings] == [(3, Severity.HIGH)]
    assert findings[0].evidence.endswith("; no service there publishes a port beyond loopback")


def test_host_network_counts_as_published(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": (
        "services:\n  api:\n    image: x\n    network_mode: host\n    environment:\n"
        "      AUTH_KEY: replace-me\n")})
    assert _found(tmp_path) == [("compose.yaml", 6, Severity.CRITICAL)]


def test_a_key_only_in_the_example_file_is_silent(tmp_path: Path) -> None:
    _write(tmp_path, {
        "hosting/docker-compose/oss/docker-compose.gh.yml": COMPOSE.replace("PORT", EXPOSED),
        "hosting/docker-compose/oss/env.oss.gh.example": ENV_FILE,
    })
    assert _found(tmp_path) == []


@pytest.mark.parametrize("name", ["env.oss.gh.example", "app.env.sample", "app.env.template", "app.env.dist",
                                  "APP.ENV.EXAMPLE"])
def test_a_template_a_compose_file_names_is_never_read(tmp_path: Path, name: str) -> None:
    _write(tmp_path, {"compose.yaml": f"services:\n  api:\n    image: x\n    env_file: {name}\n    ports: ['80:80']\n",
                      name: ENV_FILE})
    findings, scanned = placeholder_key.scan(tmp_path)
    assert findings == [] and scanned == {"compose.yaml"}


def test_an_environment_fallback_to_a_placeholder_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": (
        "services:\n  api:\n    image: x\n    environment:\n"
        "      - AGENTA_AUTH_KEY=${AGENTA_AUTH_KEY:-replace-me}\n"
        "      - AGENTA_CRYPT_KEY=${AGENTA_CRYPT_KEY:-replace-me}\n"
        "      - LOG_LEVEL=changeme\n"
        "      - SESSION_SECRET=${SESSION_SECRET}\n"
        "      - API_TOKEN\n"
        "    ports: ['80:80']\n")})
    findings, _ = placeholder_key.scan(tmp_path)
    assert [(f.line_number, f.severity) for f in findings] == [(5, Severity.CRITICAL)]
    assert findings[0].evidence == (
        "service `api`: AGENTA_AUTH_KEY is `${AGENTA_AUTH_KEY:-...}`, and Compose uses its fallback "
        "`replace-me` whenever AGENTA_AUTH_KEY is unset or empty, a placeholder anyone can read; service "
        "`api` there publishes port `80:80` on every interface")
    assert redact_evidence(findings[0].evidence) == findings[0].evidence


def test_the_mapping_form_and_a_literal_are_read(tmp_path: Path) -> None:
    _write(tmp_path, {"docker-compose.yml": (
        "services:\n  api:\n    image: x\n    environment:\n"
        "      API_TOKEN: changeme\n      ADMIN_SECRET: '${S-Your-Secret-Here}'\n      EMPTY_TOKEN:\n")})
    assert _found(tmp_path) == [("docker-compose.yml", 5, Severity.HIGH), ("docker-compose.yml", 6, Severity.HIGH)]


@pytest.mark.parametrize(("env_file", "reported"), [
    ("app.env", True),
    ("./conf/../app.env", True),
    ("[app.env]", True),
    ("\n      - path: app.env\n        required: false", True),
    ("${ENV_FILE}", False),
    ("${ENV_FILE:?set it}", False),
    ("missing.env", False),
    ("../outside.env", False),
])
def test_how_an_env_file_path_is_read(tmp_path: Path, env_file: str, reported: bool) -> None:
    root = tmp_path / "project"
    _write(root, {"compose.yaml": f"services:\n  api:\n    image: x\n    env_file: {env_file}\n    ports: ['80:80']\n",
                  "app.env": ENV_FILE})
    _write(tmp_path, {"outside.env": ENV_FILE})
    assert bool(_found(root)) is reported


def test_an_env_file_symlinked_outside_the_project_is_not_read(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("symlinks need privileges on Windows")
    root = tmp_path / "project"
    _write(root, {"compose.yaml": "services:\n  api:\n    image: x\n    env_file: app.env\n    ports: ['80:80']\n"})
    _write(tmp_path, {"outside.env": ENV_FILE})
    os.symlink(tmp_path / "outside.env", root / "app.env")
    assert _found(root) == []


def test_how_an_env_file_line_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": "services:\n  api:\n    image: x\n    env_file: app.env\n",
                      "app.env": (
                          "# AUTH_KEY=replace-me\n"
                          "export AUTH_KEY=changeme\n"
                          'API_TOKEN="replace-me"\n'
                          "BOT_TOKEN='Changeme'\n"
                          "SESSION_SECRET='${X:-replace-me}'\n"
                          "WEBHOOK_SECRET=${WEBHOOK_SECRET:-change-me}\n"
                          "SIGNING_TOKEN=changeme # rotate before prod\n"
                          "REFRESH_TOKEN=changeme#not-a-comment\n"
                          "PASSWORD=${PASSWORD}\n"
                          "LOG_LEVEL=replace-me\n"
                          "API_KEY\n")})
    findings, _ = placeholder_key.scan(tmp_path)
    assert [(f.line_number, f.severity) for f in findings] == [
        (2, Severity.HIGH), (3, Severity.HIGH), (4, Severity.HIGH), (6, Severity.HIGH), (7, Severity.HIGH)]
    assert findings[0].evidence.startswith("`AUTH_KEY` is `changeme`, a placeholder anyone can read")
    assert findings[2].evidence.startswith("`BOT_TOKEN` is `Changeme`")


def test_one_line_naming_two_keys_keeps_the_stronger(tmp_path: Path) -> None:
    assert _py(tmp_path, 'ADMIN_TOKEN = API_TOKEN = os.getenv("T") or "changeme"') == [
        ("settings.py", 3, Severity.CRITICAL)]


def test_only_files_that_could_hold_a_finding_count_as_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {
        "plain.py": "import os\nAPI_TOKEN = os.getenv('API_TOKEN')\n",
        "word.py": "LABEL = 'placeholder'\n",
        "workflow.yml": "on: push\njobs: {}\n",
        "compose.yaml": "services:\n  api:\n    image: x\n",
        "deploy/compose.yaml": "services:\n  api:\n    image: x\n    env_file: app.env\n",
    })
    _, scanned = placeholder_key.scan(tmp_path)
    assert scanned == {"word.py", "deploy/compose.yaml"}


@pytest.mark.parametrize("folder", ["node_modules/pkg", ".venv/lib", ".claude/worktrees/w", "build"])
def test_vendored_and_build_trees_are_skipped(tmp_path: Path, folder: str) -> None:
    _write(tmp_path, {f"{folder}/settings.py": 'import os\nAUTH_KEY = os.getenv("A") or "changeme"\n'})
    assert _found(tmp_path) == []


def test_an_env_file_two_compose_files_load_keeps_the_stronger_finding(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a/compose.yaml": "services:\n  api:\n    image: x\n    env_file: ../app.env\n    ports: ['127.0.0.1:80:80']\n",
        "b/compose.yaml": "services:\n  api:\n    image: x\n    env_file: ../app.env\n    ports: ['80:80']\n",
        "c/compose.yaml": "services:\n  api:\n    image: x\n    env_file: ../app.env\n",
        "app.env": "AUTH_KEY=replace-me\n",
    })
    findings, _ = placeholder_key.scan(tmp_path)
    assert [(f.file_path, f.severity) for f in findings] == [("app.env", Severity.CRITICAL)]
    assert "`b/compose.yaml`" in findings[0].evidence


def test_services_that_name_one_env_file_report_it_once(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": (
        "services:\n"
        "  api:\n    image: x\n    env_file: [app.env, ./app.env]\n"
        "  worker:\n    image: x\n    env_file: app.env\n    ports: ['80:80']\n"),
        "app.env": "AUTH_KEY=replace-me\n"})
    findings, _ = placeholder_key.scan(tmp_path)
    assert len(findings) == 1 and "service `api`" in findings[0].evidence
    assert findings[0].severity == Severity.CRITICAL


def test_a_yaml_merge_key_in_environment_is_not_followed(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": (
        "x-env: &env\n  AUTH_KEY: replace-me\nservices:\n  api:\n    image: x\n"
        "    environment:\n      <<: *env\n    ports: ['80:80']\n")})
    assert _found(tmp_path) == []


def test_a_compose_or_env_file_over_the_config_cap_is_not_read(tmp_path: Path) -> None:
    compose = "services:\n  api:\n    image: x\n    environment:\n      AUTH_KEY: replace-me\n"
    _write(tmp_path, {
        "at/compose.yaml": compose + "#" * (CONFIG_MAX_BYTES - len(compose) - 1) + "\n",
        "over/compose.yaml": compose + "#" * (CONFIG_MAX_BYTES - len(compose)) + "\n",
    })
    assert (tmp_path / "at/compose.yaml").stat().st_size == CONFIG_MAX_BYTES
    assert _found(tmp_path) == [("at/compose.yaml", 5, Severity.HIGH)]

    env = "AUTH_KEY=replace-me\n"
    _write(tmp_path / "env", {
        "compose.yaml": "services:\n  a:\n    image: x\n    env_file: [at.env, over.env]\n",
        "at.env": env + "#" * (CONFIG_MAX_BYTES - len(env) - 1) + "\n",
        "over.env": env + "#" * (CONFIG_MAX_BYTES - len(env)) + "\n",
    })
    assert _found(tmp_path / "env") == [("at.env", 1, Severity.HIGH)]


def test_a_compose_file_that_does_not_parse_is_skipped(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": "services:\n  api: [\n    environment: AUTH_KEY=replace-me\n"})
    assert _found(tmp_path) == []


# ---- the whole scan -------------------------------------------------------------------


def test_agenta_v0_133_1s_layout_through_the_engine(tmp_path: Path) -> None:
    _write(tmp_path, {
        "api/oss/src/utils/env.py": AGENTA_V0_133_1,
        "hosting/docker-compose/oss/env.oss.gh.example": ENV_FILE,
    })
    _agenta_deploy(tmp_path)
    findings = [f for f in run_scan(project_root=tmp_path).findings if f.rule_id == RULE]
    assert [(f.file_path, f.line_number, f.severity) for f in findings] == [
        ("api/oss/src/utils/env.py", 5, Severity.CRITICAL),
        ("hosting/docker-compose/oss/.env.oss.gh", 3, Severity.CRITICAL),
    ]


def test_agenta_v0_133_2s_code_is_silent_and_a_kept_placeholder_still_reported(tmp_path: Path) -> None:
    _write(tmp_path, {"api/oss/src/utils/env.py": AGENTA_V0_133_2})
    _agenta_deploy(tmp_path)
    findings = [f for f in run_scan(project_root=tmp_path).findings if f.rule_id == RULE]
    assert [(f.file_path, f.line_number) for f in findings] == [("hosting/docker-compose/oss/.env.oss.gh", 3)]


def test_the_rule_names_its_record_and_weaknesses() -> None:
    rule = RULES[RULE]
    assert rule.severity == Severity.CRITICAL and rule.cve_references == ["CVE-2026-155908", "CVE-2026-157278"]
    assert rule.category.value == "secret-exposure"
    for cwe in ("CWE-1392", "CWE-1393", "CWE-1188"):
        assert cwe in rule.description
    for gap in ("a helper function", "a config loader", "a constants module", "outside the word list",
                "An env file no compose file names", "Kubernetes manifests, Helm values", "any language but Python",
                "over 512,000 bytes", "over 1,000,000 bytes"):
        assert gap in rule.limitations, gap
    assert "Agenta 0.133.2" in rule.remediation


# ---- the Agenta image pin -------------------------------------------------------------

PIN = "AAK-AGENTA-CVE-2026-155908-001"
CVES = Path(__file__).parent / "fixtures" / "cves" / "cve-2026-155908-agenta"


def _image_rules(root: Path, image: str) -> set[str]:
    _write(root, {"docker-compose.yml": f"services:\n  api:\n    image: {image}\n"})
    return {f.rule_id for f in run_scan(project_root=root).findings if f.rule_id.startswith("AAK-AGENTA-")}


@pytest.mark.parametrize(("tag", "fires"), [
    ("v0.48.0", False),          # no env file with the key
    ("v0.49.0", True),           # the example env files ship replace-me
    ("0.62.1", True),            # GHCR's tags 0.62.1 to 0.81.1 carry no v
    ("0.78.0", True),            # the fallback arrives
    ("v0.133.1", True),
    ("v0.133.2", False),         # refuses a placeholder at startup
    ("v0.133.7", False),
    ("latest", False),           # the v0.133.7 digest on 2026-12-19
    ("${AGENTA_API_IMAGE_TAG:-latest}", False),
])
def test_the_pin_reads_the_tag(tmp_path: Path, tag: str, fires: bool) -> None:
    found = _image_rules(tmp_path, f"ghcr.io/agenta-ai/agenta-api:{tag}")
    assert (PIN in found) is fires


def test_the_pin_and_the_earlier_agenta_pin_meet_below_v0_122_5(tmp_path: Path) -> None:
    assert _image_rules(tmp_path, "ghcr.io/agenta-ai/agenta-api:v0.100.0") == {
        PIN, "AAK-AGENTA-CVE-2026-142652-001"}


def test_the_pin_fixtures() -> None:
    vulnerable = run_scan(project_root=CVES / "vulnerable").findings
    assert [(f.rule_id, f.severity, f.line_number) for f in vulnerable if f.rule_id == PIN] == [
        (PIN, Severity.CRITICAL, 3)]
    assert not [f for f in run_scan(project_root=CVES / "negative").findings if f.rule_id == PIN]


def test_the_pin_rule() -> None:
    rule = RULES[PIN]
    assert rule.severity == Severity.CRITICAL and rule.cve_references == ["CVE-2026-155908"]
    assert "from v0.49.0 below v0.133.2" in rule.title
    assert "AAK-AUTH-PLACEHOLDER-KEY-001" in rule.limitations
