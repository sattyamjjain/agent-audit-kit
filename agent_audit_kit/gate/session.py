"""The summary a session starts with: what the project's agent config holds now.

`aak hook <host> session-start` cannot block anything; it tells the agent, in at
most `SUMMARY_MAX_CHARS` characters, what a scan of the agent files would report,
whether a pinned server launch changed, whether a feed is stale and how the gate
is set. It also warms uv's cache: the installed command is the one hook that runs
without `--offline`.

1. The project is walked from its root (`fastpath.find_project_root` of the
   session's directory), pruned as the scanners prune a walk, to `WALK_MAX_DEPTH`
   directories down. Regular files whose kind is an agent surface are kept, at most
   `WALK_MAX_FILES`; the walk stops after `WALK_MAX_ENTRIES` names.
2. They are checked with `fastpath.check_files` in batches of `BATCH` files (the
   scanner imports are paid once, by the first), stopping when the time since the
   hook started passes `BUDGET_SECONDS`; the summary then says it is partial. The
   findings of advisory-tier rules are counted and left out, as `aak scan .`
   leaves them out (`rules/tiers.py`, the config's `include-advisory` and `rules`).
3. `pinning.pin_changes` when the pin file exists (offline: it compares the
   configs with the pins, and starts nothing).
4. The feeds' ages, as the checks read them.

Each step that fails is named in the summary with a way to see why, and the rest
still run.
"""

from __future__ import annotations

import os
import stat
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_audit_kit.gate.settings import GateSettings, with_project

__all__ = [
    "BATCH",
    "BUDGET_SECONDS",
    "SUMMARY_MAX_CHARS",
    "WALK_MAX_DEPTH",
    "WALK_MAX_ENTRIES",
    "WALK_MAX_FILES",
    "summary",
]

SUMMARY_MAX_CHARS = 2_000
WALK_MAX_DEPTH = 4
WALK_MAX_FILES = 200
WALK_MAX_ENTRIES = 20_000
BATCH = 50
BUDGET_SECONDS = 3.0
_EXAMPLES = 3


class _Run:
    """What one summary found, step by step."""

    def __init__(self, clock: Callable[[], float], budget: float) -> None:
        self.clock = clock
        self.deadline = clock() + budget
        self.budget = budget
        self.files: list[Path] = []
        self.walk_cut = False
        self.checked = 0
        self.stopped = False
        self.findings: list[Any] = []
        self.advisory = 0
        self.incomplete = 0
        self.feeds: dict[str, Any] = {}
        self.problems: list[str] = []
        self.pins = ""

    def late(self) -> bool:
        return self.clock() > self.deadline


def _regular(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    from agent_audit_kit.fastpath import CONTENT_MAX_BYTES

    return stat.S_ISREG(st.st_mode) and st.st_size <= CONTENT_MAX_BYTES


def _walk(root: Path, run: _Run) -> None:
    from agent_audit_kit import filekinds
    from agent_audit_kit.scanners._helpers import kept_dirs

    top = os.fspath(root)
    seen = 0
    for dirpath, dirnames, filenames in os.walk(top):
        depth = 0 if dirpath == top else os.path.relpath(dirpath, top).count(os.sep) + 1
        dirnames[:] = [] if depth >= WALK_MAX_DEPTH else kept_dirs(dirpath, dirnames, root)
        for name in sorted(filenames):
            seen += 1
            if seen > WALK_MAX_ENTRIES or len(run.files) >= WALK_MAX_FILES or run.late():
                run.walk_cut = True
                return
            full = os.path.join(dirpath, name)
            rel = Path(full).relative_to(root).as_posix()
            if filekinds.classify(rel).agent_surface and _regular(full):
                run.files.append(Path(full))


def _check(root: Path, run: _Run) -> None:
    from agent_audit_kit import fastpath
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.commands._common import _load_config
    from agent_audit_kit.models import SCANNER_FAIL_RULE_ID

    config = _load_config(None, root)
    # The org policy as every report applies it: its lists, its locked rules and
    # waiver bounds, its overrides, and its floor's `include-advisory`.
    policy_run = _policy_scan.quiet_project(root, config)
    # The nested configs above the files, as `aak scan` reads them; one that cannot be
    # used leaves the root's settings in force (the summary never stops on it).
    try:
        _policy_scan.tree_for_paths(policy_run, root, [_rel(f, root) for f in run.files], config)
    except Exception:  # noqa: BLE001 - as `quiet_project`: the root's settings still apply
        policy_run.tree = None
    nested_advisory = policy_run.tree is not None and policy_run.tree.sets("include_advisory")
    # The root config's rule and path lists, as `aak scan` reads them; one that
    # cannot be read filters nothing.
    try:
        rules, excludes, ignores = _policy_scan.config_lists(policy_run, config)
    except Exception:  # noqa: BLE001 - as above
        rules = excludes = ignores = None
    quiet = _policy_scan.hidden_rules(policy_run, config)
    seen: set[int] = set()
    for start in range(0, len(run.files), BATCH):
        if start and run.late():
            run.stopped = True
            return
        batch = run.files[start:start + BATCH]
        for check in fastpath.check_files(
            batch, project_root=root, max_files=len(batch), org_policy=policy_run.policy,
            rules=rules, exclude_rules=excludes, ignore_paths=ignores,
            adjust_suppressions=lambda settings: _policy_scan.clamp_suppressions(policy_run, settings),
            drop=_policy_scan.drop_filter(policy_run),
        ):
            _policy_scan.apply(policy_run, check.result)
            run.feeds = run.feeds or dict(check.result.data_feeds)
            for finding in check.result.findings:
                if id(finding) in seen:
                    continue  # an incomplete-run finding is shared by every file of its batch
                seen.add(id(finding))
                if finding.rule_id == SCANNER_FAIL_RULE_ID:
                    run.incomplete += 1
                elif finding.rule_id in (
                    _policy_scan.hidden_rules(policy_run, config, path=finding.file_path) if nested_advisory
                    else quiet
                ):
                    run.advisory += 1
                else:
                    run.findings.append(finding)
        run.checked += len(batch)


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _pins(root: Path, run: _Run) -> None:
    from agent_audit_kit import pinning

    changes = pinning.pin_changes(root)
    if not changes:
        return
    words = {"AAK-RUGPULL-001": "changed", "AAK-RUGPULL-002": "new", "AAK-RUGPULL-003": "gone"}
    counts = Counter(words.get(c.rule_id, "changed") for c in changes)
    parts = [f"{counts[w]} {w}" for w in ("changed", "new", "gone") if counts[w]]
    run.pins = f"Pins: {', '.join(parts)} since pinned (`aak verify` lists them)."


def _step(run: _Run, what: str, action: Callable[[], None]) -> None:
    try:
        action()
    except Exception as exc:  # noqa: BLE001 - a step that fails is reported, and the rest still run
        run.problems.append(f"could not {what} ({type(exc).__name__}); run `aak scan .` to see why.")


def _findings_text(run: _Run) -> str:
    from agent_audit_kit.output.notices import advisory_hidden_line

    if not run.files:
        return "no agent config files found."
    hidden = f" {advisory_hidden_line(run.advisory)}." if run.advisory else ""
    if not run.findings:
        return f"no findings in {run.checked} agent config file(s).{hidden}"
    counts = Counter(f.severity.value.upper() for f in run.findings)
    order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    head = ", ".join(f"{counts[s]} {s}" for s in order if counts[s])
    worst = sorted(run.findings, key=lambda f: (-f.severity.numeric(), f.file_path, f.line_number or 0))
    examples = ", ".join(
        f"{f.file_path}:{f.line_number} {f.rule_id}" if f.line_number else f"{f.file_path} {f.rule_id}"
        for f in worst[:_EXAMPLES]
    )
    more = " ..." if len(worst) > _EXAMPLES else ""
    return f"{head} in agent config ({examples}{more}); `aak scan .` lists them.{hidden}"


def _gate_text(settings: GateSettings) -> str:
    if settings.disabled:
        return "Config gate off (AAK_GUARD_DISABLE is set)."
    extra = []
    if settings.on_failure == "allow":
        extra.append("lets an edit it cannot check through")
    if settings.shell != "block":
        extra.append(f"shell vetting {settings.shell}")
    tail = "; " + "; ".join(extra) if extra else ""
    return f"Config gate on (fail-on {settings.fail_on}{tail})."


def _compose(version: str, run: _Run, settings: GateSettings) -> str:
    from agent_audit_kit.malicious_feed import stale_feed_warnings

    parts = [f"agent-audit-kit {version}: {_findings_text(run)}"]
    if run.walk_cut or run.stopped:
        why = f"stopped after {run.budget:g} s" if run.stopped else "the first agent files only"
        parts.append(f"(partial: {why}; {run.checked} of {len(run.files)} file(s) checked.)")
    if run.incomplete:
        parts.append(f"A scanner did not finish {run.incomplete} file(s); `aak scan .` says which.")
    if run.pins:
        parts.append(run.pins)
    parts.extend(stale_feed_warnings(run.feeds)[:2] if run.feeds else [])
    parts.append(_gate_text(settings))
    parts.extend(run.problems)
    text = " ".join(parts)
    return text if len(text) <= SUMMARY_MAX_CHARS else text[: SUMMARY_MAX_CHARS - 3] + "..."


def summary(
    cwd: Path,
    settings: GateSettings,
    *,
    version: str,
    clock: Callable[[], float] = time.monotonic,
    budget: float = BUDGET_SECONDS,
) -> str:
    """The session summary for the project around `cwd`, at most `SUMMARY_MAX_CHARS` characters."""
    run = _Run(clock, budget)
    if settings.disabled:
        return f"agent-audit-kit {version}: {_gate_text(settings)} No session check was run."
    from agent_audit_kit import fastpath

    root = fastpath.find_project_root(cwd / ".agent-audit-kit.yml")

    def tighten() -> None:
        from agent_audit_kit.commands._common import _load_config

        nonlocal settings
        settings = with_project(settings, _load_config(None, root))

    _step(run, "read .agent-audit-kit.yml", tighten)
    _step(run, "walk the project", lambda: _walk(root, run))
    _step(run, "check the agent files", lambda: _check(root, run))
    _step(run, "compare the pins", lambda: _pins(root, run))
    return _compose(version, run, settings)
