"""Which findings an `aak-ignore` comment may hide, and which nothing may.

`CONTENT_RULE_IDS` is a hand-written set, so a rule added to one of the scanners
that judge agent-read text or a malware feed would be inline-suppressible until
someone remembered to list it. The first test reads every rule id string those
modules hold and fails on one the set lacks.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from agent_audit_kit.models import INCOMPLETE_RULE_IDS, ScanResult
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import INSTRUCTION_FILE_HELD
from agent_audit_kit.sarif.fingerprints import LineCache
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.suppression import SuppressionSettings, apply_suppressions
from agent_audit_kit.suppression.baseline import Baseline, finding_key
from agent_audit_kit.suppression.policy import CONTENT_MODULES, CONTENT_RULE_IDS, inline_allowed, never_suppressed
from agent_audit_kit.suppression.waivers import parse_waivers

PKG = Path(__file__).resolve().parent.parent / "agent_audit_kit"
_ID_RE = re.compile(r"AAK-[A-Z0-9]+(?:-[A-Z0-9]+)*")


def _rule_ids_in(path: Path) -> set[str]:
    """Rule ids in the module's string constants, docstrings left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)
    }
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            found.update(_ID_RE.findall(node.value))
    return found


@pytest.mark.parametrize("module", CONTENT_MODULES)
def test_every_rule_a_content_module_names_is_inline_exempt(module: str) -> None:
    ids = _rule_ids_in(PKG / "scanners" / f"{module}.py")
    assert ids, f"{module} names no rule id; is it still a scanner?"
    missing = sorted(ids - CONTENT_RULE_IDS)
    assert not missing, f"{module} reports {missing}, which an aak-ignore comment could then silence"


def test_the_llm_scan_ids_are_inline_exempt() -> None:
    assert _rule_ids_in(PKG / "llm_scan.py") <= CONTENT_RULE_IDS


def test_the_instruction_file_rules_held_from_gating_are_inline_exempt() -> None:
    assert INSTRUCTION_FILE_HELD <= CONTENT_RULE_IDS


def test_every_content_rule_is_registered() -> None:
    assert sorted(CONTENT_RULE_IDS - set(RULES)) == []


def test_inline_allowed_and_never_suppressed() -> None:
    assert inline_allowed("AAK-MCP-009")
    assert not inline_allowed("AAK-IPI-WILD-CORPUS-001")
    for rule_id in INCOMPLETE_RULE_IDS:
        assert never_suppressed(rule_id) and not inline_allowed(rule_id)


def test_an_incomplete_run_survives_every_suppression(tmp_path: Path) -> None:
    """A suppressed AAK-INTERNAL-SCANNER-FAIL would make an incomplete run read
    as clean (#743): no comment, waiver or baseline hides one."""
    (tmp_path / "a.py").write_text("x = 1  # aak-ignore: AAK-INTERNAL-SCANNER-FAIL,AAK-LLM-002 fine\n", encoding="utf-8")
    findings = [make_finding(rule_id, "a.py", "scanner='x' error=boom", 1) for rule_id in sorted(INCOMPLETE_RULE_IDS)]
    cache = LineCache(tmp_path)
    baseline = Baseline("b.json", {finding_key(f, cache): 1 for f in findings})
    result = ScanResult(findings=list(findings))
    apply_suppressions(result, tmp_path, SuppressionSettings(baseline=baseline), line_cache=cache)
    assert [f.rule_id for f in result.findings] == sorted(INCOMPLETE_RULE_IDS)
    assert not result.suppressed and result.incomplete
    for rule_id in INCOMPLETE_RULE_IDS:
        with pytest.raises(ValueError, match="cannot be waived"):
            parse_waivers([{"rule": rule_id, "reason": "r", "owner": "o", "expires": "2099-12-31"}])
