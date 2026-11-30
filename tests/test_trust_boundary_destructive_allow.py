"""AAK-TRUST-011: an allow entry that approves a destructive command by prefix.

Claude Code's permissions page: a trailing `*` after a space "also matches the bare
command", `Bash(ls*)` "matches `lsof` too", and `:*` "is an equivalent way to write a
trailing wildcard". SchemaBounce/Kolumn-sdk issue #36 ships `Bash(rm:*)`,
`Bash(kubectl delete:*)` and `Bash(kubectl exec:*)` among its allows.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.scanners import trust_boundary
from agent_audit_kit.scanners.trust_boundary import scan

RULE = "AAK-TRUST-011"
CONTEXT_ALLOWS = ["Bash(rm:*)", "Bash(kubectl delete:*)", "Bash(kubectl exec:*)", "Bash(git push --force:*)"]


def _settings(root: Path, allow: list[Any] | None = None, deny: list[Any] | None = None,
              name: str = "settings.json") -> Path:
    path = root / ".claude" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    permissions: dict[str, Any] = {}
    if allow is not None:
        permissions["allow"] = allow
    permissions["deny"] = deny if deny is not None else ["Read(./.env)"]
    path.write_text(json.dumps({"permissions": permissions}, indent=2), encoding="utf-8")
    return path


def _hits(root: Path, **kwargs: Any) -> list[Any]:
    return [f for f in scan(root, **kwargs)[0] if f.rule_id == RULE]


def test_the_context_entries_are_one_finding_each_on_their_lines(tmp_path: Path) -> None:
    _settings(tmp_path, CONTEXT_ALLOWS)
    hits = _hits(tmp_path)
    assert [(h.evidence, h.line_number) for h in hits] == [
        ("Bash(rm:*) approves rm with any arguments", 4),
        ("Bash(kubectl delete:*) approves kubectl delete with any arguments", 5),
        ("Bash(kubectl exec:*) approves kubectl exec with any arguments", 6),
        ("Bash(git push --force:*) approves git push --force with any arguments", 7),
    ]
    assert {h.severity.value for h in hits} == {"medium"}
    assert get_rule(RULE).severity.value == "medium"


@pytest.mark.parametrize("entry", [
    "Bash(rm *)", "Bash(rm*)", "Bash(rm -rf:*)", "Bash(rmdir:*)", "Bash(shred -u *)", "Bash(dd:*)",
    "Bash(mkfs:*)", "Bash(kubectl drain:*)", "Bash(helm uninstall *)", "Bash(terraform destroy:*)",
    "Bash(docker rm:*)", "Bash(docker system prune *)", "Bash(git push -f:*)",
    "Bash(git reset --hard:*)", "Bash(git clean -fd:*)", "Bash(chmod -R 777:*)", "Bash(chown -R *)",
    "Bash(sudo:*)", "Bash(sudo rm:*)", "PowerShell(Remove-Item *)", "PowerShell(remove-item:*)",
    "PowerShell(rm *)", "PowerShell(kubectl delete *)",
])
def test_each_destructive_prefix_is_reported(tmp_path: Path, entry: str) -> None:
    _settings(tmp_path, [entry])
    [hit] = _hits(tmp_path)
    assert hit.evidence.startswith(f"{entry} approves ") and hit.evidence.endswith(" with any arguments")


@pytest.mark.parametrize("entry", [
    "Bash(npm test)", "Bash(git status:*)", "Bash(rmate:*)", "Bash(kubectl get:*)",
    "Bash(rm -rf ./build)",           # one exact command
    "Bash(rm * /tmp/x)",              # a wildcard not at the end
    "Bash(git push:*)",               # shorter prefix: stated in the limitations
    "Bash(kubectl:*)",
    "Bash(ddgr:*)", "Bash(docker rmi:*)", "Bash(git push --force-with-lease:*)",
    "Bash(RM:*)",                     # Bash rules are compared as written
    "Bash(*)",                        # AAK-TRUST-003's, not this rule's
    "Bash", "Read(./rm/**)", "WebFetch(domain:rm.example)",
    "PowerShell(Get-ChildItem *)",
    7, None,
])
def test_entries_that_approve_no_listed_command_are_not_reported(tmp_path: Path, entry: Any) -> None:
    _settings(tmp_path, [entry])
    assert _hits(tmp_path) == []


def test_the_same_entries_in_deny_are_not_reported(tmp_path: Path) -> None:
    _settings(tmp_path, allow=["Bash(npm test)"], deny=CONTEXT_ALLOWS)
    assert _hits(tmp_path) == []


def test_ask_entries_are_not_reported(tmp_path: Path) -> None:
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"permissions": {"ask": CONTEXT_ALLOWS, "deny": ["Read(./.env)"]}}))
    assert _hits(tmp_path) == []


def test_an_entry_also_denied_word_for_word_is_still_reported(tmp_path: Path) -> None:
    """Stated in the limitations: deny entries are not subtracted."""
    _settings(tmp_path, allow=["Bash(rm:*)"], deny=["Bash(rm:*)"])
    assert len(_hits(tmp_path)) == 1


def test_a_repeated_entry_is_one_finding(tmp_path: Path) -> None:
    _settings(tmp_path, ["Bash(sudo:*)", "Bash(npm test)", "Bash(sudo:*)"])
    assert len(_hits(tmp_path)) == 1


def test_the_rule_leaves_the_broad_allow_baseline_alone(tmp_path: Path) -> None:
    """AAK-TRUST-003 reports the same entries it did before this rule."""
    _settings(tmp_path, ["Bash", "Bash(*)", *CONTEXT_ALLOWS])
    broad = sorted(f.evidence for f in scan(tmp_path)[0] if f.rule_id == "AAK-TRUST-003")
    assert broad == ["Broad permission allow: Bash", "Broad permission allow: Bash(*)"]
    assert len(_hits(tmp_path)) == 4


def test_settings_local_and_user_settings_are_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    _settings(project, ["Bash(sudo:*)"], name="settings.local.json")
    home = tmp_path / "home"
    _settings(home, ["Bash(terraform destroy:*)"])
    monkeypatch.setattr(trust_boundary.Path, "home", classmethod(lambda cls: home))
    files = sorted(h.file_path for h in _hits(project, include_user_config=True))
    assert files[0] == ".claude/settings.local.json"
    assert files[1].endswith("home/.claude/settings.json")
    assert [h.file_path for h in _hits(project)] == [".claude/settings.local.json"]


def test_the_entry_line_is_not_taken_from_a_hook_matcher_above_it(tmp_path: Path) -> None:
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    data = {"hooks": {"PreToolUse": [{"matcher": "Bash(rm:*)", "hooks": [{"type": "command", "command": "x"}]}]},
            "permissions": {"allow": ["Bash(rm:*)"], "deny": ["Read(./.env)"]}}
    path.write_text(json.dumps(data, indent=2))
    [hit] = _hits(tmp_path)
    assert path.read_text().splitlines()[hit.line_number - 1].strip().startswith('"Bash(rm:*)"')
    assert '"allow"' in path.read_text().splitlines()[hit.line_number - 2]


def test_the_limitation_names_what_the_rule_reads() -> None:
    text = get_rule(RULE).limitations
    for word in ("`kubectl exec`", "`git push --force`", "`sudo`", "`Remove-Item`", "`Bash(git push:*)`",
                 "`Bash(rm * /tmp)`", "not subtracted", "--include-user-config"):
        assert word in text, word
