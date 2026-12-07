"""AAK-CODEX-001, -002 and -003: Codex settings that drop the approval prompt, the sandbox, or its network fence.

The fixtures under `tests/fixtures/codex/` hold one setting each (vulnerable), the
settings that keep the prompt and the sandbox (negative), a user's own config and
profile file (`user-home/`, read with CODEX_HOME pointed at it), a file whose key
names appear before the keys (`placement/`), and the threat note's probe file
(`probe-p1/`). The limitation pairs are under `tests/fixtures/limitations/AAK-CODEX-*`.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from agent_audit_kit.discovery import discover_agents
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.scanners import agent_trust_surface, codex_config
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES

FIXTURES = Path(__file__).parent / "fixtures" / "codex"
CONFIG = ".codex/config.toml"


def _found(root: Path, **kwargs: object) -> list[tuple[str, Severity, int | None]]:
    findings, _files = codex_config.scan(root, **kwargs)  # type: ignore[arg-type]
    return [(f.rule_id, f.severity, f.line_number) for f in findings]


def _project(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".codex" / "config.toml"
    path.parent.mkdir(parents=True)
    path.write_bytes(text.encode("utf-8"))  # exact bytes: the cap test counts them
    return tmp_path


# ---- One setting each ------------------------------------------------------------


@pytest.mark.parametrize(("case", "expected"), [
    ("never", [("AAK-CODEX-001", Severity.HIGH, 2)]),
    ("danger", [("AAK-CODEX-002", Severity.HIGH, 2)]),
    ("danger-permissions", [("AAK-CODEX-002", Severity.HIGH, 1)]),
    ("network", [("AAK-CODEX-003", Severity.MEDIUM, 4)]),
    ("network-dotted", [("AAK-CODEX-003", Severity.MEDIUM, 2)]),
])
def test_each_setting_is_reported_at_its_key(case: str, expected: list) -> None:
    assert _found(FIXTURES / case) == expected


@pytest.mark.parametrize("case", ["on-request", "workspace-write-no-network", "read-only-network"])
def test_a_config_that_keeps_the_prompt_and_the_sandbox_is_read_and_reports_nothing(case: str) -> None:
    findings, files = codex_config.scan(FIXTURES / case)
    assert (findings, files) == ([], {CONFIG})


def test_the_evidence_names_the_file_the_setting_and_who_it_reaches() -> None:
    [finding] = codex_config.scan(FIXTURES / "never")[0]
    assert finding.file_path == CONFIG
    assert finding.evidence == (
        '.codex/config.toml: approval_policy is "never", so Codex runs commands without asking '
        "for everyone who trusts this project"
    )


def test_the_sandbox_finding_says_when_nothing_asks_either(tmp_path: Path) -> None:
    root = _project(tmp_path, 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    sandbox = next(f for f in codex_config.scan(root)[0] if f.rule_id == "AAK-CODEX-002")
    assert 'approval_policy is "never" too, so nothing asks before they run' in sandbox.evidence
    alone = codex_config.scan(FIXTURES / "danger")[0][0]
    assert "nothing asks" not in alone.evidence


def test_network_access_with_no_sandbox_mode_says_so() -> None:
    [finding] = codex_config.scan(FIXTURES / "network-dotted")[0]
    assert "with no sandbox_mode set" in finding.evidence
    [finding] = codex_config.scan(FIXTURES / "network")[0]
    assert 'with sandbox_mode "workspace-write"' in finding.evidence


def test_no_network_finding_beside_a_sandbox_that_is_off(tmp_path: Path) -> None:
    """With the sandbox off, AAK-CODEX-002 is the finding; the network fence is moot."""
    root = _project(tmp_path, 'sandbox_mode = "danger-full-access"\n\n[sandbox_workspace_write]\nnetwork_access = true\n')
    assert [rule for rule, _sev, _line in _found(root)] == ["AAK-CODEX-002"]


@pytest.mark.parametrize("text", [
    'approval_policy = "Never"\n',
    'approval_policy = ["never"]\n',
    'sandbox_mode = "danger_full_access"\n',
    'default_permissions = "danger-full-access"\n',
    '[sandbox_workspace_write]\nnetwork_access = "true"\n',
    "sandbox_workspace_write = true\n",
    'profiles = "ci"\n',
])
def test_a_value_codex_would_not_take_as_the_setting_is_not_reported(tmp_path: Path, text: str) -> None:
    assert _found(_project(tmp_path, text)) == []


# ---- Where each finding is placed -----------------------------------------------


def test_a_key_name_in_a_comment_a_string_or_an_array_is_not_the_key() -> None:
    assert _found(FIXTURES / "placement") == [
        ("AAK-CODEX-001", Severity.HIGH, 8),
        ("AAK-CODEX-002", Severity.HIGH, 9),
    ]


def test_quoted_and_spaced_keys_are_placed(tmp_path: Path) -> None:
    root = _project(tmp_path, (
        'model = "gpt-5"\n"approval_policy" = "never"\n'
        "[[skills.config]]\nsandbox_mode = 1\n"
        "[ sandbox_workspace_write ]\nnetwork_access = true\n"
    ))
    assert _found(root) == [("AAK-CODEX-001", Severity.HIGH, 2), ("AAK-CODEX-003", Severity.MEDIUM, 6)]


def test_an_inline_table_places_its_key_on_the_table_s_line(tmp_path: Path) -> None:
    root = _project(tmp_path, 'model = "gpt-5"\nsandbox_workspace_write = { network_access = true }\n')
    assert _found(root) == [("AAK-CODEX-003", Severity.MEDIUM, 2)]


def test_key_lines_follow_tables_dotted_keys_and_values_over_several_lines() -> None:
    text = (
        'a = """\nb = 1\n"""\n'          # 1-3: a string, not a key `b`
        "c = [\n  1,\n  2,\n]\n"          # 4-7
        "[t]\nd.e = 1\n"                  # 8-9
        "[[arr]]\nf = 1\n"                # 10-11: an array of tables' keys are left out
        "[u . 'v.w']\ng = { h = 1 }\n"    # 12-13
    )
    lines = codex_config._key_lines(text)
    assert lines == {
        ("a",): 1, ("c",): 4, ("t",): 8, ("t", "d", "e"): 9, ("u", "v.w"): 12, ("u", "v.w", "g"): 13,
    }
    assert codex_config._line(lines, ("u", "v.w", "g", "h")) == 13
    assert codex_config._line(lines, ("nowhere",)) is None


# ---- The user's own config --------------------------------------------------------


@pytest.fixture
def user_home(monkeypatch: pytest.MonkeyPatch) -> Path:
    home = FIXTURES / "user-home"
    monkeypatch.setenv("CODEX_HOME", str(home))
    return home


def test_the_user_config_and_profile_files_are_read_only_under_the_flag(tmp_path: Path, user_home: Path) -> None:
    assert codex_config.scan(tmp_path) == ([], set())
    findings, files = codex_config.scan(tmp_path, include_user_config=True)
    config, fast = (user_home / "config.toml").as_posix(), (user_home / "fast.config.toml").as_posix()
    assert files == {config, fast}
    assert [(f.file_path, f.rule_id, f.severity, f.line_number) for f in findings] == [
        # The legacy profile table, one level below the rule; the top level asks.
        (config, "AAK-CODEX-001", Severity.MEDIUM, 5),
        (config, "AAK-CODEX-002", Severity.MEDIUM, 6),
        # A profile file `--profile fast` selects.
        (fast, "AAK-CODEX-001", Severity.MEDIUM, 1),
        (fast, "AAK-CODEX-003", Severity.LOW, 4),
    ]
    assert all(f.evidence.endswith("this is your user config, so you may have set it on purpose") for f in findings)
    assert "in [profiles.ci]" in findings[0].evidence


def test_the_engine_passes_the_flag(tmp_path: Path, user_home: Path) -> None:
    def ids(**kwargs: object) -> Counter[str]:
        result = run_scan(project_root=tmp_path, rules=["AAK-CODEX-001", "AAK-CODEX-002", "AAK-CODEX-003"], **kwargs)  # type: ignore[arg-type]
        return Counter(f.rule_id for f in result.findings)

    assert ids() == Counter()
    assert ids(include_user_config=True) == Counter({"AAK-CODEX-001": 2, "AAK-CODEX-002": 1, "AAK-CODEX-003": 1})


def test_a_codex_home_that_is_the_project_is_read_once_as_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path, 'approval_policy = "never"\n')
    monkeypatch.setenv("CODEX_HOME", str(root / ".codex"))
    findings, files = codex_config.scan(root, include_user_config=True)
    assert files == {CONFIG}
    assert [(f.rule_id, f.severity) for f in findings] == [("AAK-CODEX-001", Severity.HIGH)]


def test_a_project_profile_table_is_not_read(tmp_path: Path) -> None:
    """Codex ignores `profiles` in a project's file (limitation, AAK-CODEX-001's blind spot)."""
    root = _project(tmp_path, '[profiles.ci]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    assert _found(root) == []


def test_a_custom_agent_file_is_not_read() -> None:
    """Codex's subagent page: an agent file cannot override the parent's approval and sandbox."""
    root = Path(__file__).parent / "fixtures" / "limitations" / "AAK-CODEX-002" / "blind_spot"
    findings, files = codex_config.scan(root)
    assert findings == [] and files == {CONFIG}


# ---- Files not read ----------------------------------------------------------------


def test_the_size_cap_is_the_one_the_limitation_states(tmp_path: Path) -> None:
    for rule_id in ("AAK-CODEX-001", "AAK-CODEX-002", "AAK-CODEX-003"):
        assert get_rule(rule_id).limitations.endswith("a file over 1,000,000 bytes is not read.")
    assert CONFIG_MAX_BYTES == 1_000_000
    head = 'approval_policy = "never"\n'
    at_cap = _project(tmp_path / "at", head + "#" * (CONFIG_MAX_BYTES - len(head) - 1) + "\n")
    over = _project(tmp_path / "over", head + "#" * (CONFIG_MAX_BYTES - len(head)) + "\n")
    assert [rule for rule, _s, _l in _found(at_cap)] == ["AAK-CODEX-001"]
    assert codex_config.scan(over) == ([], set())


@pytest.mark.parametrize("text", ['approval_policy = "never"\napproval_policy = "never"\n', "approval_policy = \n"])
def test_a_file_that_does_not_parse_is_skipped(tmp_path: Path, text: str) -> None:
    assert codex_config.scan(_project(tmp_path, text)) == ([], set())


def test_a_file_the_parser_refuses_is_reported_as_not_read(tmp_path: Path) -> None:
    root = _project(tmp_path, 'approval_policy = "never"\n' + ".".join(["k"] * 80) + " = 1\n")
    result = run_scan(project_root=root)
    refused = [
        f for f in result.findings
        if f.rule_id == "AAK-INTERNAL-SCANNER-FAIL" and Path(f.file_path).as_posix().endswith(CONFIG)
    ]
    assert refused and not [f for f in result.findings if f.rule_id.startswith("AAK-CODEX-")]


def test_a_config_in_a_subdirectory_is_not_read(tmp_path: Path) -> None:
    _project(tmp_path / "packages" / "web", 'approval_policy = "never"\n')
    assert codex_config.scan(tmp_path) == ([], set())


# ---- The probe file, every reader --------------------------------------------------


def test_the_probe_file_reports_approval_sandbox_and_its_mcp_servers() -> None:
    result = run_scan(project_root=FIXTURES / "probe-p1")
    found = {f.rule_id for f in result.findings if f.file_path == CONFIG}
    assert {
        "AAK-CODEX-001", "AAK-CODEX-002", "AAK-MCP-001", "AAK-MCP-009", "AAK-TRANSPORT-001", "AAK-SECRET-008",
    } <= found
    # The `[mcp_servers]` tables reach the MCP rules through the Codex dialect.
    assert {"AAK-MCP-003", "AAK-MCP-005", "AAK-MCP-ATTEST-001", "AAK-SUPPLY-001"} <= found
    assert all(f.line_number for f in result.findings if f.file_path == CONFIG)


def test_agent_trust_surface_does_not_report_the_codex_keys_again() -> None:
    findings, files = agent_trust_surface.scan(FIXTURES / "probe-p1")
    assert CONFIG in files
    assert [f.rule_id for f in findings if f.file_path == CONFIG] == []


def test_discover_lists_codex_with_its_servers() -> None:
    agents = {a.name: a for a in discover_agents(project_root=FIXTURES / "probe-p1")}
    codex = agents["OpenAI Codex"]
    assert codex.config_files == [str(FIXTURES / "probe-p1" / ".codex" / "config.toml")]
    assert codex.mcp_server_count == 2
    assert codex.not_scanned_files == []


def test_the_rules_carry_their_references() -> None:
    for rule_id, asi in (("AAK-CODEX-001", ["ASI02", "ASI09"]), ("AAK-CODEX-002", ["ASI05", "ASI03"]),
                         ("AAK-CODEX-003", ["ASI02"])):
        rule = get_rule(rule_id)
        assert rule.owasp_agentic_references == asi
        assert rule.owasp_mcp_references == []  # a Codex config is not an MCP surface
        assert rule.aicm_references == ["IAM-05", "STA-08"]


def test_no_home_directory_reads_the_project_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    root = _project(tmp_path, 'approval_policy = "never"\n')
    monkeypatch.setattr(Path, "home", staticmethod(no_home))
    findings, files = codex_config.scan(root, include_user_config=True)
    assert files == {CONFIG} and [f.rule_id for f in findings] == ["AAK-CODEX-001"]
