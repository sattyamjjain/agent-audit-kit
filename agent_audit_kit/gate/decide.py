"""The decision on an edit, and on Claude Code's `ConfigChange`.

For each file an edit touches:

1. Its kind (`fastpath.kind_of`, the classification `aak check-file` uses). A kind
   outside `GATE_KINDS` gets no decision at once, with no engine import, unless it
   is the baseline file `.agent-audit-kit.yml` names.
2. The text the edit leaves: the payload's whole content, its replacements
   applied to the file's current text (an edit the host would refuse on its own,
   because its old text is missing or not unique, gets no decision), or a Codex
   hunk applied (a hunk that matches nowhere is an internal error).
3. `protect.weakening`: an edit that weakens the gate is denied whatever it adds.
4. `commands.check_file.configured_check` on the new text and on the current one,
   both with the project's committed waivers and baseline and without the
   `aak-ignore` comments in the content (an edit cannot silence itself, R36). The
   new findings are the multiset difference on `(rule id, evidence)`: an edit is
   denied for what it adds or changes, never for what the file already had, so an
   agent can still fix a file that has a CRITICAL. A new finding at or above
   `fail_on` from a rule that gates builds denies; findings already there at that
   level, and new ones below it or from held rules, are a note. The decision reads
   every finding, advisory-tier ones included, so the tier (`rules/tiers.py`)
   never changes it at any `fail-on`; the notes leave out what the tier hides, as
   `aak scan` does.
5. A new text the check could not finish (a scanner crashed or refused it) is an
   internal error.

Any exception becomes `errors.failure`: denied under `on_failure: block`.
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from agent_audit_kit.filekinds import AGENT_SURFACE_KINDS
from agent_audit_kit.gate import shell
from agent_audit_kit.gate.errors import NONE, Decision, GateError, failure
from agent_audit_kit.gate.payloads import GateFile, GateRequest, apply_replacements
from agent_audit_kit.gate.settings import GateSettings, with_project

__all__ = ["GATE_KINDS", "config_change", "decide", "new_findings"]

#: The file kinds an edit is judged on: the agent surfaces, and the dependency
#: manifests an agent installs through.
GATE_KINDS: frozenset[str] = AGENT_SURFACE_KINDS | {"package-manifest"}

#: The most findings a reason lists, and the most characters of each one's evidence.
_SHOWN = 5
_EVIDENCE = 160
_BASELINE_SUFFIXES = (".json", ".sarif")


def _note(settings: GateSettings) -> None:
    for line in settings.notes:
        print(f"agent-audit-kit: {line}", file=sys.stderr)


def _project(path: Path, settings: GateSettings) -> tuple[Path, GateSettings]:
    """The file's project root, and `settings` tightened by its `.agent-audit-kit.yml`."""
    from agent_audit_kit import fastpath
    from agent_audit_kit.commands._common import _load_config

    root = fastpath.find_project_root(path)
    tightened = with_project(settings, _load_config(None, root))
    _note(tightened)
    return root, tightened


def _read_current(path: Path) -> bytes | None:
    """The file's bytes now (a link followed), or None when there is no file."""
    from agent_audit_kit.fastpath import CONTENT_MAX_BYTES
    from agent_audit_kit.scanners._helpers import read_bytes_capped

    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return read_bytes_capped(path, CONTENT_MAX_BYTES)


def _proposed(change: GateFile, current: bytes | None) -> tuple[bytes | None, bool]:
    """`(the bytes the edit leaves, whether there is anything to decide)`; None bytes: no file."""
    if change.deleted:
        return None, True
    if change.proposed is not None:
        return change.proposed, True
    if change.patch is not None:
        # A move applies the hunks to the file it moves from.
        base = _read_current(change.origin) if change.origin is not None else current
        if base is None:
            return None, False  # Codex refuses to update a file that is not there.
        from agent_audit_kit.gate import codex_patch

        try:
            text = codex_patch.apply(change.patch, base.decode("utf-8", "surrogateescape"))
        except codex_patch.PatchError as exc:
            raise GateError(str(exc)) from None
        return text.encode("utf-8", "surrogateescape"), True
    before = current.decode("utf-8", "surrogateescape") if current is not None else None
    after = apply_replacements(before, change.edits)
    if after is None:
        return None, False
    return after.encode("utf-8", "surrogateescape"), True


def new_findings(after: list[Any], before: list[Any]) -> list[Any]:
    """The findings of `after` that `before` does not have, as a multiset on
    `(rule id, evidence)`: two identical findings where there was one is one new."""
    left = Counter((f.rule_id, f.evidence) for f in before)
    out = []
    for finding in after:
        key = (finding.rule_id, finding.evidence)
        if left[key]:
            left[key] -= 1
        else:
            out.append(finding)
    return out


def _cut(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= _EVIDENCE else flat[: _EVIDENCE - 3] + "..."


def _listed(findings: list[Any]) -> str:
    parts = []
    for f in findings[:_SHOWN]:
        where = f", line {f.line_number}" if f.line_number else ""
        parts.append(f"{f.rule_id} ({f.severity.value.upper()}{where}) {f.title}: {_cut(f.evidence)}")
    more = len(findings) - _SHOWN
    return "; ".join(parts) + (f"; and {more} more" if more > 0 else "")


def _ordered(findings: list[Any]) -> list[Any]:
    return sorted(findings, key=lambda f: (-f.severity.numeric(), f.line_number or 0, f.rule_id))


def _check(path: Path, content: bytes) -> Any:
    from agent_audit_kit.commands.check_file import configured_check

    check, _floor, _fail_on = configured_check(path, content=content, inline_suppressions=False, keep_advisory=True)
    return check


def _advisory(check: Any) -> frozenset[str]:
    """The advisory-tier rules the project's reports hide, left out of the notes
    (under the org policy's defaults and floor, and the nested configs above the
    file, as every report reads them)."""
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.commands._common import _load_config

    config = _load_config(None, check.root)
    run = _policy_scan.for_project(check.root, config, echo=None)
    _policy_scan.tree_for_paths(run, check.root, [check.rel], config)
    return _policy_scan.hidden_rules(run, config, path=check.rel)


def _judged(path: Path, current: bytes | None, proposed: bytes, settings: GateSettings) -> Decision:
    from agent_audit_kit.commands._common import SEVERITY_MAP
    from agent_audit_kit.models import SCANNER_FAIL_RULE_ID
    from agent_audit_kit.rules.gating import gates_build

    after = _check(path, proposed)
    shown = after.rel or str(path)
    if after.result.incomplete:
        failed = "; ".join(_cut(f.evidence) for f in after.result.scanner_failures[:2])
        raise GateError(f"a scanner did not finish {shown} as the edit leaves it ({failed})")
    before = _check(path, current).result.findings if current is not None else []
    found = [f for f in after.result.findings if f.rule_id != SCANNER_FAIL_RULE_ID]
    added = new_findings(found, [f for f in before if f.rule_id != SCANNER_FAIL_RULE_ID])
    threshold = SEVERITY_MAP[settings.fail_on]
    denying = _ordered([f for f in added if f.severity >= threshold and gates_build(f.rule_id)])
    if denying:
        return Decision("deny", (
            f"agent-audit-kit denied this edit to {shown}: it adds {_listed(denying)}. Change the edit so it "
            "does not add them, or ask the user to make it (`aak rule show <ID>` explains a rule)."
        ))
    notes = []
    new_ids = {id(f) for f in added}
    quiet = _advisory(after)
    kept = [f for f in found if id(f) not in new_ids and f.severity >= threshold and f.rule_id not in quiet]
    if kept:
        notes.append(f"{shown} already has {_listed(_ordered(kept))}; this edit does not add it.")
    lower = _ordered([f for f in added if f.severity >= SEVERITY_MAP["medium"] and f.rule_id not in quiet])
    if lower:
        notes.append(f"this edit to {shown} adds {_listed(lower)}.")
    if not after.checked and after.reason:
        notes.append(f"{shown} ({after.kind}) was not judged: {after.reason}.")
    return Decision(context=" ".join(f"agent-audit-kit: {n}" for n in notes))


def _is_baseline(path: Path, root: Path) -> bool:
    from agent_audit_kit.gate.protect import baseline_path

    named = baseline_path(root)
    return named is not None and named == Path(os.path.realpath(path))


def _judge(change: GateFile, kind: str, root: Path, settings: GateSettings) -> Decision:
    from agent_audit_kit.gate import protect

    baseline = kind not in GATE_KINDS
    if baseline and not _is_baseline(change.path, root):
        return NONE
    if change.unknown:
        raise GateError(f"the hook input names {change.path.name} but not what the edit writes there")
    current = _read_current(change.path)
    proposed, decidable = _proposed(change, current)
    if not decidable:
        return NONE
    reason = protect.weakening(change.path, kind, current, proposed, baseline=baseline)
    if reason:
        return Decision("deny", f"agent-audit-kit: {protect.WEAKENS} ({reason}).")
    if baseline or proposed is None:
        return NONE
    return _judged(change.path, current, proposed, settings)


def _file(change: GateFile, settings: GateSettings) -> Decision:
    """The decision on one file of an edit; any exception fails closed (decision 3)."""
    from agent_audit_kit import fastpath

    try:
        kind = fastpath.kind_of(change.path).kind
        if kind not in GATE_KINDS and change.path.suffix.lower() not in _BASELINE_SUFFIXES:
            return NONE
        root, settings = _project(change.path, settings)  # rebound, so a failure below sees the project's
        return _judge(change, kind, root, settings)
    except Exception as exc:  # noqa: BLE001 - every failure is a decision, never a crash (decision 3)
        return failure(exc, change.path.name, settings.on_failure)


def combine(decisions: list[Decision]) -> Decision:
    """One decision from several: a deny if any denies, every reason and note kept."""
    reasons = [d.reason for d in decisions if d.denies and d.reason]
    notes = [d.context for d in decisions if d.context]
    if reasons:
        return Decision("deny", " ".join(reasons), " ".join(notes))
    return Decision(context=" ".join(notes))


def decide(request: GateRequest, settings: GateSettings) -> Decision:
    """The decision on a pre-tool hook call: its shell command, and each file it touches."""
    if settings.disabled:
        return NONE
    decisions = [_shell(request.command, request.cwd, settings)] if request.command else []
    decisions.extend(_file(change, settings) for change in request.paths)
    return combine(decisions)


def _shell(command: str, cwd: Path, settings: GateSettings) -> Decision:
    """A shell command: the prefilter first, so most commands cost one regex search."""
    if not shell.PREFILTER.search(command):
        return NONE
    try:
        _root, tightened = _project(cwd / ".agent-audit-kit.yml", settings)
    except Exception as exc:  # noqa: BLE001 - a config the gate cannot read fails closed (decision 3)
        return failure(exc, None, settings.on_failure)
    return shell.judge(command, tightened)


def config_change(request: GateRequest, settings: GateSettings) -> Decision:
    """Claude Code's `ConfigChange`: block the reload of a changed file only on a
    CRITICAL finding in it. The content before the change is not given, so new and
    old findings cannot be told apart, and a HIGH would block the user's own edits."""
    from agent_audit_kit import fastpath
    from agent_audit_kit.models import Severity
    from agent_audit_kit.rules.gating import gates_build

    path = request.config_path
    if settings.disabled or path is None:
        return NONE
    try:
        if fastpath.kind_of(path).kind not in GATE_KINDS:
            return NONE
        _root, settings = _project(path, settings)
        current = _read_current(path)
        if current is None:
            return NONE
        check = _check(path, current)
        if check.result.incomplete:
            raise GateError(f"a scanner did not finish {check.rel or path.name}")
        critical = _ordered([
            f for f in check.result.findings if f.severity >= Severity.CRITICAL and gates_build(f.rule_id)
        ])
    except Exception as exc:  # noqa: BLE001 - every failure is a decision, never a crash (decision 3)
        return failure(exc, path.name, settings.on_failure)
    if not critical:
        return NONE
    return Decision("deny", (
        f"agent-audit-kit blocked loading the changed {check.rel or path.name}: it has {_listed(critical)}. "
        "Fix the file, then it loads."
    ))
