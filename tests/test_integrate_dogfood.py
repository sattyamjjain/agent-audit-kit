"""What AAK reports on a project `aak integrate` has written into, per host.

A team that runs `aak integrate` and then `aak scan` sees only the findings every
install of an MCP server or hook draws from AAK's own rules: the uvx launch
(AAK-MCP-005), the hook inventory (AAK-HOOK-004), and, where the command created
`.claude/settings.json` beside a
`.mcp.json`, the missing MCP allowlist (AAK-TRUST-007). That one judges the project,
not AAK's entries. `enabledMcpjsonServers` decides which project servers Claude Code
starts without asking, a trust decision `aak integrate` leaves to the team
(coordinator decision for queue item 48, 2026-12-07, recorded for the owner, who may
choose to have it written): the command prints a note instead, and
`aak fix --unsafe-fixes` writes an empty list. Nothing HIGH or CRITICAL, and nothing
from the rules that judge the text an agent reads (AAK-AGENT-*, the auditor agent
included), the skills (AAK-SKILL-*) or a hook that fails open (AAK-HOOK-FAILOPEN-*).
The attestation note (AAK-MCP-ATTEST-001) is an advisory-tier rule (`rules/tiers.py`):
`aak scan` counts it and lists it only with `--include-advisory`, so it is the one
rule the hidden part may hold.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.integrate.hosts import HOSTS
from agent_audit_kit.rules.tiers import ADVISORY, hide_advisory

EXPECTED = {"AAK-MCP-005", "AAK-HOOK-004", "AAK-TRUST-007"}
#: What `aak scan` hides by default and lists with `--include-advisory`.
HIDDEN = {"AAK-MCP-ATTEST-001"}
NEVER = ("AAK-AGENT-", "AAK-SKILL-", "AAK-HOOK-FAILOPEN-", "AAK-INTERNAL-")


def _integrated(root: Path, hosts: str, *extra: str) -> list:
    result = CliRunner().invoke(cli, ["integrate", hosts, str(root), "--with", "mcp,hooks,skills,instructions,agent",
                                      "--experimental-hooks", *extra])
    assert result.exit_code == 0, result.output
    scanned = run_scan(root)
    advisory = {f.rule_id for f in scanned.findings if f.rule_id in ADVISORY}
    assert advisory <= HIDDEN <= ADVISORY
    hide_advisory(scanned)
    return scanned.findings


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_an_integrated_project_draws_only_the_expected_findings(tmp_path: Path, host: str) -> None:
    findings = _integrated(tmp_path, host)
    assert {f.rule_id for f in findings} <= EXPECTED, sorted({f.rule_id for f in findings} - EXPECTED)
    assert not [f for f in findings if f.severity.value in ("critical", "high")]
    assert not [f for f in findings if f.rule_id.startswith(NEVER)]


def test_every_host_at_once_with_the_fail_open_options(tmp_path: Path) -> None:
    findings = _integrated(tmp_path, ",".join(sorted(HOSTS)), "--on-failure", "allow", "--fail-on", "critical")
    assert {f.rule_id for f in findings} <= EXPECTED
    assert not [f for f in findings if f.rule_id.startswith(NEVER)]


def test_the_allowlist_finding_is_the_projects_and_aak_fix_clears_it(tmp_path: Path) -> None:
    findings = _integrated(tmp_path, "claude")
    assert [f.file_path for f in findings if f.rule_id == "AAK-TRUST-007"] == [".claude/settings.json"]
    from agent_audit_kit.fix import run_fixes

    run_fixes(tmp_path, dry_run=False, rule_ids=["AAK-TRUST-007"], unsafe_fixes=True)
    assert "AAK-TRUST-007" not in {f.rule_id for f in run_scan(tmp_path).findings}
