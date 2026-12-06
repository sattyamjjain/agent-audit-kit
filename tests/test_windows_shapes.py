"""Configs and hooks written the Windows way, read the same on every OS.

Windows users commit these files, so a POSIX runner scans them too. AAK-MCP-006
reported `C:\\Program Files\\nodejs\\node.exe` as a relative command and
`node.exe` as an unknown one; AAK-MCP-007 judged `.\\server` as a package;
AAK-MCP-010 knew only POSIX roots; AAK-HOOK-003 only POSIX write targets. Each
limitation sentence these rules gained has a case below, from the fixtures in
`tests/fixtures/windows-shapes/`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.scanners import hook_injection, mcp_config
from agent_audit_kit.scanners.hook_injection import _OUTSIDE_TARGET

SHAPES = Path(__file__).parent / "fixtures" / "windows-shapes"
_SERVER_RE = re.compile(r"Server '([^']+)'")


def _servers(case: str, rule_id: str) -> set[str]:
    found = [f for f in mcp_config.scan(SHAPES / case)[0] if f.rule_id == rule_id]
    names = set()
    for finding in found:
        match = _SERVER_RE.search(finding.evidence)
        assert match, finding.evidence
        names.add(match.group(1))
    return names


def _hook_commands(case: str) -> list[str]:
    found = [f for f in hook_injection.scan(SHAPES / case)[0] if f.rule_id == "AAK-HOOK-003"]
    return sorted(f.evidence.split(": ", 1)[1] for f in found)


def test_mcp_006_a_relative_or_variable_rooted_command_still_fires() -> None:
    assert _servers("mcp-vulnerable", "AAK-MCP-006") == {"relative-exe", "env-rooted"}


def test_mcp_006_drive_unc_and_suffixed_launchers_are_not_relative() -> None:
    assert _servers("mcp-negative", "AAK-MCP-006") == set()


def test_mcp_007_a_windows_local_path_is_not_a_package() -> None:
    assert _servers("mcp-negative", "AAK-MCP-007") == set()
    assert _servers("mcp-vulnerable", "AAK-MCP-007") == {"unpinned"}


def test_mcp_010_windows_and_powershell_roots_fire() -> None:
    assert _servers("mcp-vulnerable", "AAK-MCP-010") == {
        "drive-root", "drive-root-slash", "profile", "profile-lower", "home-drive", "vscode-profile",
        "powershell-home",
    }


def test_mcp_010_a_specific_profile_a_braced_home_and_a_bare_drive_do_not() -> None:
    assert _servers("mcp-negative", "AAK-MCP-010") == set()


def test_hook_003_windows_temp_profile_and_drive_folders_fire() -> None:
    assert _hook_commands("hooks-vulnerable") == sorted([
        "cp .env %TEMP%/stash.env",
        "cp .env %tmp%/stash.env",
        "echo x >> %USERPROFILE%/.bashrc",
        "cp .env '$env:TEMP\\stash.env'",
        "cp .env $env:USERPROFILE/stash.env",
        "echo x > C:/Users/Public/x.txt",
        'cp .env "C:\\Users\\Public\\x"',
        "mkdir d:/windows/temp/x",
    ])


def test_hook_003_an_unquoted_backslash_path_a_lookalike_or_a_read_does_not() -> None:
    assert _hook_commands("hooks-negative") == []


@pytest.mark.parametrize("word, outside", [
    ("/tmp/x", True),
    ("%TEMP%", True),
    ("%Temp%\\x", True),
    ("$env:TMP/x", True),
    ("C:\\Windows\\Temp\\x", True),
    ("c:/users", True),
    ("%TEMPDIR%/x", False),
    ("C:/Projects/x", False),
    ("C:/Usersx", False),
    ("x/C:/Users", False),
])
def test_hook_003_target_is_read_at_the_start_of_a_word(word: str, outside: bool) -> None:
    assert bool(_OUTSIDE_TARGET.match(word)) is outside


@pytest.mark.parametrize("rule_id, spelled", [
    ("AAK-MCP-006", ["`.exe`", "`C:/Tools/x.exe`", "UNC share", "`%ProgramFiles%\\x.exe`"]),
    ("AAK-MCP-007", ["`.\\`", "`..\\`", "`C:/`"]),
    ("AAK-MCP-010", ["`$HOME`", "`%USERPROFILE%`", "`%HOMEDRIVE%`", "`${env:USERPROFILE}`", "`C:\\Users\\alice`"]),
    ("AAK-HOOK-003", ["`%TEMP%`", "`$env:USERPROFILE`", "`C:Usersx`", "`C:/Users/x`"]),
])
def test_each_rule_states_its_windows_spellings(rule_id: str, spelled: list[str]) -> None:
    limitations = get_rule(rule_id).limitations
    assert [s for s in spelled if s not in limitations] == []


def test_mcp_007_keeps_its_last_sentence_last() -> None:
    assert get_rule("AAK-MCP-007").limitations.endswith("The same package fetched through `cmd /c npx` is not checked.")
