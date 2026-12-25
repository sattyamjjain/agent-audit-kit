"""A secret or personal number in a test or fixture file is reported one level lower.

Test files hold credentials and personal numbers on purpose (a redaction test needs a
token, a validator an Aadhaar number), and at the rule's own severity each one failed
the build of a project whose shipped code holds none. `scanners/_test_paths.py` lowers
every finding of `rules.builtin.TEST_PATH_RULES` on a test or fixture path one level,
after the engine's stand-down passes, and says so in the evidence; a key
`--verify-secrets` confirms live is CRITICAL wherever it sits. Every value below is
assembled at run time, so no secret-shaped literal sits in this file.
"""

from __future__ import annotations

import email.message
import json
import urllib.error
from pathlib import Path

import pytest

from agent_audit_kit import verification
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.rules.builtin import _TEST_PATH_LIMITATION, RULES, TEST_PATH_RULES
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scanners._test_paths import TEST_PATH_NOTE, is_test_path, lower_in_tests

_ONE_LOWER = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
}


def _body(length: int) -> str:
    """A fake key body that no stand-in filter takes for filler."""
    return ("FIXTURE" * (length // 7 + 1))[:length]


def _github() -> str:
    return "gh" + "p_" + ("T3stOnly" * 5)[:36]


# One file per rule, the name below the folder it goes in: each fires its rule alone.
_TRIGGERS: dict[str, tuple[str, str]] = {
    "AAK-SECRET-001": ("config.py", 'KEY = "' + "sk-" + "ant-" + "api03-" + _body(40) + '"\n'),
    "AAK-SECRET-002": ("config.py", 'KEY = "' + "sk-" + "proj-" + _body(40) + '"\n'),
    "AAK-SECRET-003": ("config.py", 'KEY = "' + "AK" + "IA" + "FIXTUREXFIXTUREX" + '"\n'),
    "AAK-SECRET-004": ("config.py", "SECRET_" + 'TOKEN = "' + "aB3dE5fG7hI9" + "jK1lM3nO5pQ7" + "rS9tU1vW3xY5zA7b" + '"\n'),
    # A `.key` holding no PEM text, reported by its name.
    "AAK-SECRET-005": ("server.key", "not text a PEM reader opens\n"),
    "AAK-SECRET-007": ("mcp.json", json.dumps(
        {"mcpServers": {"a": {"command": "node", "env": {"API_KEY": "literal-one"}}}})),
    "AAK-SECRET-008": ("config.py", 'TOKEN = "' + _github() + '"\n'),
    "AAK-SECRET-009": ("sa.json", json.dumps({"type": "service_" + "account", "project_id": "p"})),
    "AAK-SECRET-010": (".claude/settings.local.json", json.dumps(
        {"permissions": {"allow": ["Bash(sshpass -p Pw1x9Kq ssh h1)"]}})),
    # 234567897432 passes the Verhoeff check (tests/test_india_pii.py).
    "AAK-INDIA-PII-001": ("data.txt", "aadhaar " + "2345" + "6789" + "7432" + "\n"),
    "AAK-INDIA-PII-002": ("data.txt", "pan " + "ABCDE" + "1234F" + "\n"),
    "AAK-INDIA-PII-003": ("data.txt", "pay " + "someone" + "@oksbi" + "\n"),
    "AAK-INDIA-PII-004": ("data.txt", "branch " + "SBIN" + "0001234" + "\n"),
    "AAK-INDIA-PII-005": ("data.txt", "call " + "+91 " + "9876543210" + "\n"),
    "AAK-INDIA-PII-006": ("data.txt", "car " + "MH 12 " + "AB 1234" + "\n"),
}


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _hits(root: Path, rule_id: str) -> list[Finding]:
    return [f for f in run_scan(project_root=root, rules=[rule_id]).findings if f.rule_id == rule_id]


def test_every_lowered_rule_has_a_trigger_here() -> None:
    assert set(_TRIGGERS) == set(TEST_PATH_RULES)


@pytest.mark.parametrize("rule_id", sorted(TEST_PATH_RULES))
def test_a_finding_in_a_test_folder_is_one_level_lower(tmp_path: Path, rule_id: str) -> None:
    name, text = _TRIGGERS[rule_id]
    _write(tmp_path, f"tests/fixtures/proj/{name}", text)
    _write(tmp_path, f"src/proj/{name}", text)
    registered = RULES[rule_id].severity

    by_path = {f.file_path: f for f in _hits(tmp_path, rule_id)}

    shipped, test = by_path[f"src/proj/{name}"], by_path[f"tests/fixtures/proj/{name}"]
    assert (shipped.severity, test.severity) == (registered, _ONE_LOWER[registered])
    assert test.evidence == shipped.evidence + TEST_PATH_NOTE
    assert not shipped.evidence.endswith(TEST_PATH_NOTE)


@pytest.mark.parametrize("rule_id", ["AAK-SECRET-006", "AAK-SECRET-011", "AAK-MCP-003", "AAK-AGENT-001"])
def test_no_other_rule_is_lowered(rule_id: str) -> None:
    """AAK-SECRET-006 and -011 read only the project root's files; other families keep
    their severity in a test file."""
    finding = make_finding(rule_id, "tests/fixtures/x.json", "evidence")

    (kept,) = lower_in_tests([finding])

    assert (kept.severity, kept.evidence) == (RULES[rule_id].severity, "evidence")


def test_info_stays_info_and_the_order_is_kept() -> None:
    first = make_finding("AAK-INDIA-PII-006", "tests/a.txt", "one")
    second = make_finding("AAK-INDIA-PII-006", "src/a.txt", "two")
    third = make_finding("AAK-INDIA-PII-006", "tests/b.txt", "three")
    info = lower_in_tests([first])[0]

    assert lower_in_tests([info])[0].severity == Severity.INFO
    assert [f.evidence for f in lower_in_tests([first, second, third])] == [
        "one" + TEST_PATH_NOTE, "two", "three" + TEST_PATH_NOTE,
    ]


# The paths the limitation names, each way.
_TEST_PATHS = [
    "tests/config.py", "test/config.ts", "pkg/testdata/seed.sh", "e2e/e2e_test.go",
    "src/__tests__/auth.js", "fixtures/key.json", "src/fixture/key.json", "a/__fixtures__/b.json",
    "unittests/config.py", "attest/config.py", "testutils/env.go",
    "mock_server.py", "fakes/creds.py", "packages/server-mocks/src/key.json", "src/mock-api.ts",
    "pkg/token_test.go", "test_config.py", "config_test.py", "conftest.py",
    "src/auth.test.ts", "src/auth.spec.js", "src/auth.test.mjs", "src/view.spec.tsx",
]
_NOT_TEST_PATHS = [
    "src/config.py", "docs/guide.md", "examples/mcp.json", "latest/config.py", "contest.py",
    "packages/integration-tests/src/config.ts", "spec/auth_spec.rb", "src/testing.py",
    "openapi/api.spec.json", "src/myfixtures/key.json", "src/fixtures.ts",
    "/home/user/project/tests/config.py", "C:/Users/u/tests/config.py", "~/.claude/settings.json",
    "<scanner>", "",
]


@pytest.mark.parametrize("path", _TEST_PATHS)
def test_a_test_or_fixture_path(path: str) -> None:
    assert is_test_path(path)


@pytest.mark.parametrize("path", _NOT_TEST_PATHS)
def test_not_a_test_or_fixture_path(path: str) -> None:
    assert not is_test_path(path)


def test_every_lowered_rule_says_so_and_names_the_paths_tested_here() -> None:
    for named in ("`integration-tests/`", "`spec/`", "`attest/`", "`*.test.ts`", "`fixtures`", "`conftest.py`"):
        assert named in _TEST_PATH_LIMITATION
    assert all(RULES[r].limitations.endswith(_TEST_PATH_LIMITATION) for r in TEST_PATH_RULES)
    assert _TEST_PATH_LIMITATION not in RULES["AAK-SECRET-006"].limitations
    assert _TEST_PATH_LIMITATION not in RULES["AAK-SECRET-011"].limitations


def test_a_user_file_keeps_its_severity_under_include_user_config(tmp_path: Path) -> None:
    """A user's file is named by its whole path, so a home under a `tests/` folder (a CI
    runner's) does not make its findings test findings."""
    finding = make_finding("AAK-SECRET-008", (tmp_path / "tests" / "home" / ".env").as_posix(), "e")

    assert lower_in_tests([finding])[0].severity == Severity.CRITICAL


def test_the_note_survives_the_evidence_redactor() -> None:
    assert redact_evidence("Found GitHub token: ghp_T3st..." + TEST_PATH_NOTE).endswith(TEST_PATH_NOTE)
    assert ":" not in TEST_PATH_NOTE


class _Live:
    """Stands in for urlopen: every probe answers 200, a live key."""

    status = 200

    def __call__(self, req: object, timeout: float | None = None) -> _Live:
        return self

    def __enter__(self) -> _Live:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def test_a_key_confirmed_live_in_a_test_file_is_critical(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verification.urllib.request, "urlopen", _Live())
    _write(tmp_path, "tests/config.py", 'TOKEN = "' + _github() + '"\n')
    result = run_scan(project_root=tmp_path, rules=["AAK-SECRET-008"])
    (lowered,) = result.findings
    assert lowered.severity == Severity.HIGH

    (verified,) = verification.verify_findings(result, tmp_path).findings

    assert verified.severity == Severity.CRITICAL
    assert TEST_PATH_NOTE not in verified.evidence
    assert "[verification: CONFIRMED ACTIVE" in verified.evidence


def test_a_key_the_provider_rejects_stays_lowered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def rejected(req: object, timeout: float | None = None) -> None:
        raise urllib.error.HTTPError("https://api.github.invalid", 401, "no", email.message.Message(), None)

    monkeypatch.setattr(verification.urllib.request, "urlopen", rejected)
    _write(tmp_path, "tests/config.py", 'TOKEN = "' + _github() + '"\n')
    result = run_scan(project_root=tmp_path, rules=["AAK-SECRET-008"])

    (verified,) = verification.verify_findings(result, tmp_path).findings

    assert verified.severity == Severity.HIGH
    assert TEST_PATH_NOTE in verified.evidence
