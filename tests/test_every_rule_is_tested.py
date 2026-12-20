"""Every rule has a test that makes it fire, and a new rule one that keeps it quiet.

CONTRIBUTING.md asks a new rule for tests of "both detection and non-detection
cases". Until this file nothing checked it. It reads the tests as text and runs
none of them, so it costs a few seconds.

A firing case is one of:

- the rule id, written in a test module under tests/;
- `tests/fixtures/limitations/<ID>/positive/`, which test_rule_limitations.py fails
  on when the rule stops firing there;
- a scanner constant that holds the id, named in the test module that
  `NAMED_BY_CONSTANT` lists for it.

A quiet case is a test function that asserts an absence (`not in`, `== []`,
`== set()`, `assert not`, `is None`) and either names the rule, or has a name that
says it stays quiet (`..._is_silent`, `..._clean_...`) in a module that names at most
`_FOCUSED_MODULE` rules. That is a reading of the text, not a proof that the
assertion is about the rule, but it catches a rule that ships with no negative test.
The rules that predate this check and show none are in `WITHOUT_A_QUIET_TEST`, which
may only shrink: a new rule needs a quiet test to be registered.
"""

from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

from agent_audit_kit.rules.builtin import RULES

TESTS = Path(__file__).resolve().parent
LIMITATIONS = TESTS / "fixtures" / "limitations"

_ID_RE = re.compile(r"AAK-[A-Z0-9]+(?:-[A-Z0-9]+)*")
_ABSENCE_RE = re.compile(
    r"\bnot in\b|==\s*\[\]|==\s*set\(\)|==\s*\{\}|==\s*\(\)|==\s*0\b|\bassert not\b|\bis None\b"
)
_QUIET_NAME_RE = re.compile(
    r"silent|quiet|clean|benign|not_fire|does_not|doesnt|no_finding|negative|safe|stays|"
    r"ignore|not_flag|not_report|nothing|passes|without",
    re.I,
)
#: A module naming more rules than this is registry-wide, so a quiet-named test in it
#: says nothing about any one of them.
_FOCUSED_MODULE = 25

#: Rule id -> (test module, the scanner constant that module names it by).
NAMED_BY_CONSTANT: dict[str, tuple[str, str]] = {
    "AAK-MCP-SIDECAR-REBIND-001": ("test_mcp_sidecar_http.py", "REBIND_RULE"),
    "AAK-ORGPOLICY-HOST-DENIED-001": ("test_org_policy.py", "HOST_DENIED"),
    "AAK-ORGPOLICY-HOST-UNAPPROVED-001": ("test_org_policy.py", "HOST_UNAPPROVED"),
    "AAK-ORGPOLICY-PACKAGE-DENIED-001": ("test_org_policy.py", "PACKAGE_DENIED"),
    "AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001": ("test_org_policy.py", "PACKAGE_UNAPPROVED"),
    "AAK-ORGPOLICY-SERVER-UNAPPROVED-001": ("test_org_policy.py", "SERVER_UNAPPROVED"),
    "AAK-SHELL-DEFAULT-PROFILE-001": ("test_quoted_shell_interp.py", "PROFILE_RULE"),
}

#: Rules registered before this check (20 December 2026) whose tests show no quiet case
#: it can read. Many may have one written in a form the reader misses; a test that
#: names the rule beside an absence assertion takes it off the list.
WITHOUT_A_QUIET_TEST: frozenset[str] = frozenset({
    "AAK-A2A-005",
    "AAK-A2A-008",
    "AAK-A2A-010",
    "AAK-A2A-011",
    "AAK-A2A-012",
    "AAK-CHATCHAT-CVE-2026-75128-001",
    "AAK-HERMES-CVE-2026-140425-001",
    "AAK-KIMICODE-CVE-2026-139889-001",
    "AAK-LANGFLOW-CVE-2026-115550-001",
    "AAK-LANGFLOW-CVE-2026-115555-001",
    "AAK-LANGFLOW-CVE-2026-122088-001",
    "AAK-LANGFLOW-CVE-2026-127065-001",
    "AAK-LANGFLOW-CVE-2026-127066-001",
    "AAK-MCP-012",
    "AAK-MCP-013",
    "AAK-MCP-014",
    "AAK-MCP-017",
    "AAK-MCP-1MCP-CVE-2026-108586-001",
    "AAK-MCP-9ROUTER-CVE-2026-46339-001",
    "AAK-MCP-AGENTICFLOW-CVE-2026-58195-001",
    "AAK-MCP-AIUI-CVE-2026-140348-001",
    "AAK-MCP-APACHEANSWER-CVE-2026-71563-001",
    "AAK-MCP-APPIUM-CVE-2026-58500-001",
    "AAK-MCP-ARGOCD-CVE-2026-108585-001",
    "AAK-MCP-ATLASSIAN-CVE-2026-152943-001",
    "AAK-MCP-ATLASSIAN-CVE-2026-152967-001",
    "AAK-MCP-ATLASSIAN-CVE-2026-152979-001",
    "AAK-MCP-ATOMICAGENTS-CVE-2026-91988-001",
    "AAK-MCP-AWSAPIMCP-CVE-2026-115413-001",
    "AAK-MCP-AWSLSP-CVE-2026-137931-001",
    "AAK-MCP-CCTEMPLATES-CVE-2026-73222-001",
    "AAK-MCP-CHROMEBRIDGE-CVE-2026-102878-001",
    "AAK-MCP-CLAUDEAGENTSDK-CVE-2026-96620-001",
    "AAK-MCP-CLOUDRUN-CVE-2026-85297-001",
    "AAK-MCP-CODEEXEC-SANDBOX-002",
    "AAK-MCP-CONDUCTOR-CVE-2026-109402-001",
    "AAK-MCP-CONTENTFUL-CVE-2026-53957-001",
    "AAK-MCP-CORTEX-CVE-2026-49986-001",
    "AAK-MCP-D365FO-CVE-2026-114123-001",
    "AAK-MCP-DBTMCP-CVE-2026-44968-001",
    "AAK-MCP-DIFY-CVE-2026-105761-001",
    "AAK-MCP-DOCSERVER-CVE-2026-142221-001",
    "AAK-MCP-DOCSERVER-CVE-2026-142222-001",
    "AAK-MCP-EDGEEVER-CVE-2026-109557-001",
    "AAK-MCP-ELVIX-CVE-2026-108542-001",
    "AAK-MCP-ERROR-LEAK-001",
    "AAK-MCP-FETCHSERVER-CVE-2026-141591-001",
    "AAK-MCP-FFMPEG-CVE-2026-117568-001",
    "AAK-MCP-FLORENCE2-CVE-2026-19984-001",
    "AAK-MCP-FROMOPENAPI-CVE-2026-115750-001",
    "AAK-MCP-GATEWAY-REGISTRY-CVE-2026-100307-001",
    "AAK-MCP-GATEWAY-REGISTRY-CVE-2026-125926-001",
    "AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001",
    "AAK-MCP-GITLAB-CVE-2026-135221-001",
    "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001",
    "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001",
    "AAK-MCP-GOOGLESEARCH-CVE-2026-19337-001",
    "AAK-MCP-GRAFANA-CVE-2026-19516-001",
    "AAK-MCP-HEALTHOMICS-CVE-2026-142134-001",
    "AAK-MCP-HIDDEN-LOADER-002",
    "AAK-MCP-JOINLY-CVE-2026-142487-001",
    "AAK-MCP-JSHOOK-CVE-2026-49856-001",
    "AAK-MCP-JUNIE-CVE-2026-111091-001",
    "AAK-MCP-JUPYTER-CVE-2026-137189-001",
    "AAK-MCP-K6-CVE-2026-89039-001",
    "AAK-MCP-KICAD-CVE-2026-141546-001",
    "AAK-MCP-KIMICODE-CVE-2026-95660-001",
    "AAK-MCP-KORTIX-CVE-2026-108115-001",
    "AAK-MCP-LANGCHAIN-MONGO-CVE-2026-106119-001",
    "AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001",
    "AAK-MCP-LANGFLOW-CVE-2026-120628-001",
    "AAK-MCP-LANGGRAPH-CLI-CVE-2026-115885-001",
    "AAK-MCP-MARK3LABS-FS-CVE-2026-79534-001",
    "AAK-MCP-MCPUSE-CVE-2026-140133-001",
    "AAK-MCP-NETBOX-CVE-2026-57207-001",
    "AAK-MCP-NETLICENSING-CVE-2026-54446-001",
    "AAK-MCP-NULLHUB-CVE-2026-110616-001",
    "AAK-MCP-OBSIDIANTC-CVE-2026-115477-001",
    "AAK-MCP-OBSIDIANTC-CVE-2026-77366-001",
    "AAK-MCP-ODOOMCP-CVE-2026-108861-001",
    "AAK-MCP-OPENCLAW-CVE-2026-102807-001",
    "AAK-MCP-OPENCOMPUTERUSE-CVE-2026-108721-001",
    "AAK-MCP-PAIN001-CVE-2026-136620-001",
    "AAK-MCP-PAYLOAD-CVE-2026-105806-001",
    "AAK-MCP-PDFREADER-CVE-2026-75519-001",
    "AAK-MCP-PILLMWIKI-CVE-2026-102911-001",
    "AAK-MCP-PINEPAPER-CVE-2026-137188-001",
    "AAK-MCP-PLUGGEDIN-CVE-2026-137186-001",
    "AAK-MCP-POWERSHELL-CVE-2026-137184-001",
    "AAK-MCP-REMOTE-CVE-2026-108716-001",
    "AAK-MCP-REPOMIX-CVE-2026-49988-001",
    "AAK-MCP-REQUESTSTATE-001",
    "AAK-MCP-RIPGREP-CVE-2026-113378-001",
    "AAK-MCP-RUFLO-CVE-2026-59726-001",
    "AAK-MCP-SHARIQ-GITHUB-CVE-2026-102906-001",
    "AAK-MCP-TRINITY-CVE-2026-108756-001",
    "AAK-MCP-UNICLI-CVE-2026-58497-001",
    "AAK-MCP-UNLA-CVE-2026-108865-001",
    "AAK-MCP-UTCP-CVE-2026-101057-001",
    "AAK-MCP-VOICEMODE-CVE-2026-79535-001",
    "AAK-MCP-WHATSAPP-CVE-2026-46555-001",
    "AAK-MCP-ZSCALER-CVE-2026-59563-001",
    "AAK-OAUTH-005",
    "AAK-OAUTH-011",
    "AAK-OPENCLAW-CVE-2026-145077-001",
    "AAK-PQC-RUNTIME-001",
    "AAK-ROUTINE-001",
    "AAK-ROUTINE-002",
    "AAK-ROUTINE-003",
    "AAK-SKILL-002",
    "AAK-SKILL-004",
    "AAK-STRANDSTOOLS-CVE-2026-137930-001",
    "AAK-TAINT-CSHARP-001",
    "AAK-TAINT-CSHARP-003",
    "AAK-TAINT-CSHARP-004",
    "AAK-TAINT-CSHARP-005",
    "AAK-TAINT-CSHARP-006",
    "AAK-TAINT-JVM-004",
    "AAK-TAINT-JVM-005",
    "AAK-TAINT-PHP-002",
    "AAK-TAINT-RUBY-002",
    "AAK-TAINT-RUBY-005",
    "AAK-TAINT-SWIFT-001",
    "AAK-TAINT-SWIFT-002",
    "AAK-TAINT-SWIFT-003",
    "AAK-TAINT-SWIFT-004",
    "AAK-TAINT-SWIFT-005",
    "AAK-WEBSOCKET-SERVER-002",
})


def _names(text: str, module: str) -> set[str]:
    found = set(_ID_RE.findall(text)) & RULES.keys()
    for rule_id, (owner, constant) in NAMED_BY_CONSTANT.items():
        if owner == module and re.search(rf"\b{re.escape(constant)}\b", text):
            found.add(rule_id)
    return found


def _test_functions(source: str) -> list[tuple[str, str]]:
    """(name, source with its decorators) of every test function in a module."""
    lines = source.splitlines()
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            out.append((node.name, "\n".join(lines[start - 1 : node.end_lineno])))
    return out


def _read(modules: list[tuple[str, str]]) -> tuple[frozenset[str], frozenset[str]]:
    """(rules a test names, rules a quiet test covers) in (file name, source) pairs."""
    named: set[str] = set()
    quiet: set[str] = set()
    for module, source in modules:
        in_module = _names(source, module)
        if not in_module:
            continue
        named |= in_module
        for name, body in _test_functions(source):
            if not _ABSENCE_RE.search(body):
                continue
            in_test = _names(body, module)
            if in_test:
                quiet |= in_test
            elif _QUIET_NAME_RE.search(name) and len(in_module) <= _FOCUSED_MODULE:
                quiet |= in_module
    return frozenset(named), frozenset(quiet)


@lru_cache(maxsize=1)
def _read_tests() -> tuple[frozenset[str], frozenset[str]]:
    """What tests/*.py names and keeps quiet, this file left out."""
    return _read(
        [
            (path.name, path.read_text(encoding="utf-8"))
            for path in sorted(TESTS.glob("*.py"))
            if path.name != Path(__file__).name
        ]
    )


def _with_a_limitations_fixture() -> set[str]:
    return {d.name for d in LIMITATIONS.iterdir() if (d / "positive").is_dir()}


def test_every_rule_has_a_firing_case() -> None:
    named, _ = _read_tests()
    missing = sorted(RULES.keys() - named - _with_a_limitations_fixture())
    assert not missing, (
        f"{len(missing)} rules have no test that names them and no limitations fixture: {missing}. "
        "Add a test that makes each fire, or, if a test names it by a scanner constant, a "
        "NAMED_BY_CONSTANT row."
    )


def test_every_new_rule_has_a_quiet_case() -> None:
    _, quiet = _read_tests()
    missing = sorted(RULES.keys() - quiet - WITHOUT_A_QUIET_TEST)
    assert not missing, (
        f"{len(missing)} rules have no test that asserts they stay quiet: {missing}. Add a test "
        "that names the rule and asserts it does not fire on a benign input."
    )


def test_the_quiet_backlog_only_shrinks() -> None:
    _, quiet = _read_tests()
    gone = sorted(WITHOUT_A_QUIET_TEST - RULES.keys())
    assert not gone, f"no longer rules, drop them from WITHOUT_A_QUIET_TEST: {gone}"
    covered = sorted(WITHOUT_A_QUIET_TEST & quiet)
    assert not covered, f"these have a quiet test now, drop them from WITHOUT_A_QUIET_TEST: {covered}"


def test_constant_rows_name_real_constants() -> None:
    """A NAMED_BY_CONSTANT row is true only while the module names the constant and the
    scanner's constant still holds that id."""
    import importlib

    for rule_id, (module, constant) in NAMED_BY_CONSTANT.items():
        text = (TESTS / module).read_text(encoding="utf-8")
        assert re.search(rf"\b{re.escape(constant)}\b", text), f"{module} no longer names {constant}"
        values = []
        for scanner in sorted((TESTS.parent / "agent_audit_kit" / "scanners").glob("*.py")):
            if re.search(rf"^{re.escape(constant)}\s*=", scanner.read_text(encoding="utf-8"), re.M):
                mod = importlib.import_module(f"agent_audit_kit.scanners.{scanner.stem}")
                values.append(getattr(mod, constant))
        assert rule_id in values, f"no scanner constant {constant} holds {rule_id}"


def test_the_reader_tells_a_quiet_test_from_a_firing_one() -> None:
    """Guard the guard, on made-up modules: an absence assertion that names its rule
    counts, a quiet-named test counts for every rule of a focused module, and a test
    that only asserts a finding counts for nothing."""
    first, second, third = sorted(RULES)[:3]
    names_it = f'def test_a():\n    assert "{first}" not in ids\n'
    quiet_named = f'X = "{second}"\n\ndef test_plain_file_is_silent():\n    assert ids == set()\n'
    fires_only = f'def test_b():\n    assert "{third}" in ids\n\ndef test_c_is_silent():\n    assert ids\n'
    named, quiet = _read([("a.py", names_it), ("b.py", quiet_named), ("c.py", fires_only)])
    assert named == {first, second, third}
    assert quiet == {first, second}
