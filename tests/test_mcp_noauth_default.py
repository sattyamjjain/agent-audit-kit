"""Tests for AAK-MCP-NOAUTH-DEFAULT (CVE-2026-48814, CWE-306/862).

An MCP server that ships an auth check which fails open on an empty/unset secret,
or ships a placeholder/default credential, is unauthenticated-by-default. Anchor:
CVE-2026-48814 (Network-AI) — an incomplete fix of CVE-2026-46701 whose auth gate
still admitted requests when the secret was unset.

Fixtures pin the contract: empty-secret + 0.0.0.0 bind FLAGS; non-empty secret +
loopback PASSES. Distinct from AAK-MCP-HTTP-NOAUTH-SERVER-001 (no-auth transport):
this rule keys on fail-open auth logic + default credentials.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.mcp_noauth_default import scan

RULE_ID = "AAK-MCP-NOAUTH-DEFAULT"


def _write(tmp_path: Path, name: str, src: str) -> None:
    (tmp_path / name).write_text(src, encoding="utf-8")


def _hits(findings: list) -> list:
    return [f for f in findings if f.rule_id == RULE_ID]


# ---------------------------------------------------------------------------
# Rule registration
# ---------------------------------------------------------------------------


def test_rule_is_registered() -> None:
    assert RULE_ID in RULES
    rule = RULES[RULE_ID]
    assert rule.severity.value == "high"
    assert "CVE-2026-48814" in rule.cve_references
    assert "CVE-2026-46701" in rule.cve_references
    assert "CWE-306" in rule.description and "CWE-862" in rule.description
    assert "MCP07:2025" in rule.owasp_mcp_references


# ---------------------------------------------------------------------------
# Vulnerable — must FLAG
# ---------------------------------------------------------------------------


def test_fail_open_auth_and_empty_default_secret_flags(tmp_path: Path) -> None:
    """CVE-2026-48814 shape: empty-default secret + auth that fails open, 0.0.0.0."""
    _write(tmp_path, "server.py", '''
import os
from mcp.server.fastmcp import FastMCP

API_SECRET = os.environ.get("API_SECRET", "")   # ships unauthenticated
mcp = FastMCP("net-ai", host="0.0.0.0", port=8080)

def _is_authorized(token):
    if not API_SECRET:        # secret unset
        return True            # FAIL OPEN
    return token == API_SECRET
''')
    findings, scanned = scan(tmp_path)
    assert "server.py" in scanned
    assert _hits(findings), f"fail-open auth + empty-default secret must fire {RULE_ID}"


def test_placeholder_secret_literal_flags(tmp_path: Path) -> None:
    _write(tmp_path, "config.py", '''
from mcp.server import Server
server = Server("x")
AUTH_TOKEN = "changeme"   # placeholder credential
''')
    findings, _ = scan(tmp_path)
    assert _hits(findings), "placeholder secret literal must fire"


def test_warn_only_gate_with_public_bind_flags(tmp_path: Path) -> None:
    _write(tmp_path, "boot.py", '''
import logging
from mcp.server.fastmcp import FastMCP

SECRET = load_secret()
mcp = FastMCP("x", host="0.0.0.0")
if not SECRET:
    logging.getLogger(__name__).warning("no secret configured; running open")
mcp.run(transport="streamable-http")
''')
    findings, _ = scan(tmp_path)
    assert _hits(findings), "warn-only secret gate + 0.0.0.0 bind must fire"


@pytest.mark.parametrize("call", [
    'os.getenv("MCP_API_KEY", default="")',
    'os.environ.get("MCP_API_KEY", default="")',
])
def test_empty_default_passed_by_keyword_flags(tmp_path: Path, call: str) -> None:
    """Only the second positional argument was read as the default, so the
    keyword spelling of the same empty default went unreported."""
    _write(tmp_path, "server.py", (
        "import os\n"
        "from mcp.server.fastmcp import FastMCP\n\n"
        'mcp = FastMCP("x")\n'
        f"API_KEY = {call}\n"
    ))
    findings, _ = scan(tmp_path)
    assert [f.line_number for f in _hits(findings)] == [5]


def test_non_empty_default_passed_by_keyword_passes(tmp_path: Path) -> None:
    _write(tmp_path, "server.py", (
        "import os\n"
        "from mcp.server.fastmcp import FastMCP\n\n"
        'mcp = FastMCP("x")\n'
        'API_KEY = os.getenv("MCP_API_KEY", default=None)\n'
        'REGION = os.getenv("MCP_REGION", default="")\n'
    ))
    findings, _ = scan(tmp_path)
    assert not _hits(findings)


def test_vulnerable_mcp_config_empty_secret_0000_flags(tmp_path: Path) -> None:
    """Vulnerable MCP-config sample: empty secret + 0.0.0.0 bind."""
    _write(tmp_path, "mcp.json", json.dumps({
        "mcpServers": {
            "net-ai": {
                "host": "0.0.0.0",
                "port": 8080,
                "env": {"API_SECRET": ""},
            }
        }
    }))
    findings, _ = scan(tmp_path)
    assert _hits(findings), "empty-secret + 0.0.0.0 MCP config must fire"


# ---------------------------------------------------------------------------
# Safe — must PASS
# ---------------------------------------------------------------------------


def test_required_secret_loopback_passes(tmp_path: Path) -> None:
    _write(tmp_path, "server.py", '''
import os
from mcp.server.fastmcp import FastMCP

API_SECRET = os.environ["API_SECRET"]   # required, no empty default
mcp = FastMCP("net-ai", host="127.0.0.1", port=8080)

def _is_authorized(token):
    return token == API_SECRET           # no fail-open branch
''')
    findings, _ = scan(tmp_path)
    assert not _hits(findings), "required secret + loopback + no fail-open must pass"


def test_safe_mcp_config_real_secret_loopback_passes(tmp_path: Path) -> None:
    """Safe MCP-config sample: non-empty secret + loopback bind."""
    _write(tmp_path, "mcp.json", json.dumps({
        "mcpServers": {
            "net-ai": {
                "host": "127.0.0.1",
                "port": 8080,
                "env": {"API_SECRET": "S3cretValue-not-a-placeholder-9f2a"},
            }
        }
    }))
    findings, _ = scan(tmp_path)
    assert not _hits(findings), "real secret + loopback config must pass"


def test_non_mcp_file_with_placeholder_passes(tmp_path: Path) -> None:
    """A non-MCP module with a placeholder secret is out of scope here."""
    _write(tmp_path, "util.py", '''
API_TOKEN = "changeme"
def helper():
    return API_TOKEN
''')
    findings, _ = scan(tmp_path)
    assert not _hits(findings), "no MCP context -> must not fire"


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------


def test_sarif_carries_rule_and_remediation(tmp_path: Path) -> None:
    _write(tmp_path, "config.py", '''
from mcp.server import Server
server = Server("x")
AUTH_TOKEN = "changeme"
''')
    findings, _ = scan(tmp_path)
    assert _hits(findings)
    result = ScanResult()
    result.findings.extend(_hits(findings))
    sarif = json.loads(format_results(result))
    run = sarif["runs"][0]
    ro = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == RULE_ID)
    assert any(r["ruleId"] == RULE_ID for r in run["results"])
    assert "fail closed" in ro["help"]["text"].lower()
    assert "CVE-2026-48814" in ro["properties"]["tags"]


# ---------------------------------------------------------------------------
# The config patterns read a crafted file in linear time, and a disabled-auth
# finding names the keyword's own line.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("src", "line"), [
    ("mcp:\n  host: 0.0.0.0\nauth:\n  enabled: false\n", 3),
    ("server:\n  name: mcp\n  bind: 0.0.0.0\n  governance:\n    auth_config:\n      is_enabled: false\n", 4),
])
def test_disabled_auth_config_names_the_keyword_line(tmp_path: Path, src: str, line: int) -> None:
    """A lazy prefix before the keyword let the match start on an earlier line
    (the `0.0.0.0` line here), so the finding named that line."""
    _write(tmp_path, "config.yaml", src)
    findings, _ = scan(tmp_path)
    assert [f.line_number for f in _hits(findings)] == [line]


_OFF_CONFIG = "mcpServers:\n  docs:\n    host: 0.0.0.0\n    port: 8080\n"


@pytest.mark.parametrize("flag", [
    "auth: false", "auth: 'off'", 'auth: "no"', "auth: none", "auth: disabled # for now",
    "security: 0", "auth:\n  enabled: false", "auth: {enabled: false}",
    "disable_auth: true", "skip_auth: 1", 'allow_anonymous: "yes"', "no_auth: on",
])
def test_an_auth_off_value_flags(tmp_path: Path, flag: str) -> None:
    _write(tmp_path, "mcp-server.yaml", _OFF_CONFIG + flag + "\n")
    findings, _ = scan(tmp_path)
    assert _hits(findings), flag


@pytest.mark.parametrize("flag", [
    "auth: office365", "auth: nope", "auth: 0.5", "security: normal",
    "authentication: notifications", 'auth: "0 users"', "auth: offline-tokens",
    "disable_auth: online", "skip_auth: once", "allow_anonymous: only_health",
    "disable_auth: 10", "auth: oauth2", "disable_auth: false",
])
def test_a_value_that_only_starts_with_an_off_word_passes(tmp_path: Path, flag: str) -> None:
    """The values had no end, so any word beginning with false, 0, no, off or
    disabled (or true, 1, yes or on for the disable_* keys) read as auth off."""
    _write(tmp_path, "mcp-server.yaml", _OFF_CONFIG + flag + "\n")
    findings, _ = scan(tmp_path)
    assert not _hits(findings), flag


@pytest.mark.parametrize(("src", "fires"), [
    ('{"mcpServers": {"docs": {"host": "0.0.0.0", "auth": false}}}', True),
    ('{"mcpServers": {"docs": {"host": "0.0.0.0", "auth": "off", "port": 8080}}}', True),
    ('{"mcpServers": {"docs": {"host": "0.0.0.0", "auth": "office365"}}}', False),
    ('{"mcpServers": {"docs": {"host": "0.0.0.0", "auth": "0.5"}}}', False),
])
def test_an_auth_off_value_in_json(tmp_path: Path, src: str, fires: bool) -> None:
    """A value ends at its closing quote, or at a comma or brace when bare."""
    _write(tmp_path, "mcp.json", src)
    findings, _ = scan(tmp_path)
    assert bool(_hits(findings)) is fires


_JSON_HOST = '{"mcpServers": {"docs": {"host": "0.0.0.0", %s}}}'


@pytest.mark.parametrize("flag", [
    '"disable_auth": true',
    '"skip_auth": "yes"',
    '"allow_anonymous": 1',
    '"auth": {"enabled": false}',
    '"auth": {"provider": "none-needed", "required": false}',
    '"governance": {"auth_config": {"is_enabled": false}}',
])
def test_a_quoted_json_key_flags(tmp_path: Path, flag: str) -> None:
    """JSON quotes every key, and the key's closing quote sat between the
    keyword and its colon, so the `disable_*` flags and a nested `enabled` key
    were read in YAML and env files only: Bifrost's own setting, written as
    JSON, was silent."""
    _write(tmp_path, "mcp.json", _JSON_HOST % flag)
    findings, _ = scan(tmp_path)
    assert _hits(findings), flag


@pytest.mark.parametrize("flag", [
    '"disable_auth_logging": true',
    '"x_disable_auth": true',
    '"disable_auth": false',
    '"auth": {"enabled": true}',
    '"auth": {"enabled_features": false}',
    '"auth": {"required_scopes": false}',
])
def test_a_quoted_json_key_that_is_not_auth_off_passes(tmp_path: Path, flag: str) -> None:
    _write(tmp_path, "mcp.json", _JSON_HOST % flag)
    findings, _ = scan(tmp_path)
    assert not _hits(findings), flag


def test_a_quoted_json_flag_names_its_own_line(tmp_path: Path) -> None:
    src = '{\n  "mcpServers": {\n    "docs": {\n      "host": "0.0.0.0",\n      "disable_auth": true\n    }\n  }\n}\n'
    _write(tmp_path, "mcp.json", src)
    findings, _ = scan(tmp_path)
    assert [f.line_number for f in _hits(findings)] == [5]


_WARN_THEN = (
    "import logging\n"
    "import os\n"
    "import sys\n\n"
    "from mcp.server.fastmcp import FastMCP\n\n"
    'mcp = FastMCP("x")\n'
    'SECRET = os.environ.get("MCP_SECRET")\n\n'
    "if not SECRET:\n"
    '    logging.warning("MCP_SECRET is not set")\n'
    "{STOP}\n\n"
    'mcp.run(host="0.0.0.0")\n'
)


@pytest.mark.parametrize("stop", [
    "    quit(1)",
    "    parser.error('--secret is required')",
    "    self.arg_parser.error('--secret is required')",
    "    ctx.fail('--secret is required')",
    "    click.get_current_context().fail('--secret is required')",
    "    sys.exit(1)",
    "    os._exit(1)",
    "    os.abort()",
    "    ctx.exit(1)",
    "    exit(1)",
])
def test_a_warning_followed_by_a_stop_passes(tmp_path: Path, stop: str) -> None:
    """quit(), argparse's parser.error() and click's ctx.fail() end the process
    (or the command) as surely as sys.exit(), but none of them is named exit or
    abort, so the gate read as warn-only."""
    _write(tmp_path, "server.py", _WARN_THEN.replace("{STOP}", stop))
    findings, _ = scan(tmp_path)
    assert not _hits(findings), stop


@pytest.mark.parametrize("cont", [
    "    pass",
    "    logger.error('still serving')",
    "    log.error('still serving')",
    "    tracker.fail('MCP_SECRET')",
    "    print_error('MCP_SECRET is not set')",
    # A substring test read these as stops: they register or name an exit
    # handler, and the server carries on unauthenticated.
    "    atexit.register(cleanup)",
    "    app.on_exit(cleanup)",
    "    abort_controller_factory()",
])
def test_a_warning_that_carries_on_still_flags(tmp_path: Path, cont: str) -> None:
    _write(tmp_path, "server.py", _WARN_THEN.replace("{STOP}", cont))
    findings, _ = scan(tmp_path)
    assert [f.line_number for f in _hits(findings)] == [10], cont


_CRAFTED_CONFIGS = {
    # 4 KB of this took 16 seconds: the key prefix, the key path, two adjacent
    # `\s*` and the nested-`enabled` window all rescanned the newline run.
    "auth-newlines": "auth:" + "\n" * 990_000 + "x",
    "auth-repeated": "auth: " * 165_000,
    "auth-path": "auth." * 198_000,
    # `[\w-]*secret[\w-]*` started at every character and tried every `secret`
    # in the run: 5,000 characters took 66 seconds.
    "secret-run": "secret" * 165_000,
    "word-run": "a" * 990_000,
    # The quoted key forms: a keyword's closing quote, then no colon.
    "quoted-flags": '"disable_auth"' * 70_000,
    "quoted-enabled": '{"auth": {"enabled"' * 52_000,
    "quoted-enabled-run": '{"auth": {' + '"enabled"' * 110_000,
    # The placeholder words joined the value alternation (19 Dec): a run of one, and
    # keys whose value just misses one at the boundary.
    "placeholder-run": "replace-me" * 99_000,
    "placeholder-near-misses": "auth_key=replace-mex " * 47_000,
}


@pytest.mark.parametrize("shape", sorted(_CRAFTED_CONFIGS))
def test_a_crafted_config_scans_in_linear_time(tmp_path: Path, shape: str) -> None:
    """Just under the scanner's 1,000,000-byte file cap, with the MCP hint and a
    non-loopback bind so the config patterns run. The bound is loose for slow
    CI runners; each takes about a second or less."""
    import time

    src = "mcp 0.0.0.0\n" + _CRAFTED_CONFIGS[shape]
    assert len(src) < 1_000_000
    _write(tmp_path, "config.yaml", src)
    started = time.perf_counter()
    findings, _ = scan(tmp_path)
    assert time.perf_counter() - started < 10.0
    assert _hits(findings) == []


_CONDITIONAL_STOP = '''\
import logging
import os
import sys

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")
HOST = "0.0.0.0"
API_TOKEN = os.environ.get("API_TOKEN")
DEV = os.environ.get("DEV") == "1"

if not API_TOKEN:
    logging.warning("API_TOKEN is not set")
    {stop}("refusing to start without API_TOKEN")
'''


@pytest.mark.parametrize(("stop", "warn_only"), [
    ("(logging.warning if DEV else sys.exit)", False),  # ends in `sys.exit`
    ("(DEV or sys.exit)", False),
    ("(lambda: sys.exit)()", False),  # returns the function, but was always read as a stop
    ("(logging.warning if DEV else lambda: sys.exit)", False),
    ("(not (DEV or sys.exit))", True),  # the source ends in a bracket
    ("(sys.exit if DEV else logging.warning)", True),
])
def test_a_stop_named_at_the_end_of_any_callee_is_read_as_one(tmp_path: Path, stop: str, warn_only: bool) -> None:
    """A callee is judged by the end of its source, whatever kind of expression
    it is: a rewrite that judged only names and attributes reported the first
    gate here as warn-only (HIGH), where the rule had always read it as one
    that stops in production."""
    _write(tmp_path, "server.py", _CONDITIONAL_STOP.format(stop=stop))
    findings, _ = scan(tmp_path)
    assert ("Missing-secret check only logs a warning" in " ".join(f.evidence for f in findings)) is warn_only


# ---------------------------------------------------------------------------
# Env files named `.env`: Python gives the name no suffix, so 0.7.11 skipped it
# while it read prod.env. Built at run time: the repository refuses `.env*` files.
# ---------------------------------------------------------------------------

_ENV_TEXT = "# mcp server\nHOST={host}\nAUTH_KEY={key}\n"


@pytest.mark.parametrize("key", ["changeme", "replace-me", "Your-Key-Here", '"change-this"'])
def test_a_file_named_dot_env_is_read(tmp_path: Path, key: str) -> None:
    _write(tmp_path, ".env", _ENV_TEXT.format(host="0.0.0.0", key=key))
    findings, scanned = scan(tmp_path)
    assert [(f.file_path, f.line_number, f.severity.value) for f in _hits(findings)] == [(".env", 3, "high")]
    assert scanned == {".env"}


def test_a_dot_env_with_a_loopback_host_is_silent(tmp_path: Path) -> None:
    _write(tmp_path, ".env", _ENV_TEXT.format(host="127.0.0.1", key="changeme"))
    assert _hits(scan(tmp_path)[0]) == []


@pytest.mark.parametrize(("name", "read"), [
    (".env.local", True),
    (".env.production", True),
    ("prod.env", True),
    (".env.example", False),
    (".env.sample", False),
    (".env.template", False),
    (".env.dist", False),
    (".ENV.EXAMPLE", False),
    ("env", False),
    (".envrc", False),
])
def test_which_env_file_names_are_read(tmp_path: Path, name: str, read: bool) -> None:
    _write(tmp_path, name, _ENV_TEXT.format(host="0.0.0.0", key="replace-me"))
    assert bool(_hits(scan(tmp_path)[0])) is read


@pytest.mark.parametrize("word", ["replace-me", "REPLACE_ME", "replaceme", "change-this", "changethis",
                                  "your-key-here"])
def test_the_placeholder_words_count_in_python_too(tmp_path: Path, word: str) -> None:
    _write(tmp_path, "server.py", f'from mcp.server.fastmcp import FastMCP\nAUTH_TOKEN = "{word}"\n')
    assert [f.line_number for f in _hits(scan(tmp_path)[0])] == [2]


def test_a_word_inside_a_longer_value_is_not_a_placeholder(tmp_path: Path) -> None:
    _write(tmp_path, ".env", _ENV_TEXT.format(host="0.0.0.0", key="replace-me-with-a-real-key"))
    _write(tmp_path, "server.py", 'from mcp import Server\nAUTH_TOKEN = "replace-me-with-a-real-key"\n')
    assert _hits(scan(tmp_path)[0]) == []
