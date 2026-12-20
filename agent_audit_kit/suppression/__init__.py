"""Suppressions: `aak-ignore` comments, `waivers` and the baseline.

Three ways to accept a finding, applied after every finding is in (the scan,
`--llm-scan`, `--probe-tls`, `--sessions`) and before scoring and the
`--fail-on` gate:

1. A finding that records an incomplete run is never suppressed.
2. Waivers in `.agent-audit-kit.yml` first. An active waiver that matches
   suppresses the finding. A matching waiver past its `expires` date, with no
   active one beside it, reopens the finding (a rejected suppression on it) and
   stops the search, so neither a comment nor the baseline keeps hiding a risk
   whose acceptance ran out.
3. An `aak-ignore` comment on or above the flagged line (`inline.py`), unless
   the rule judges text an agent reads or a malware feed's verdict
   (`policy.inline_allowed`).
4. The baseline last (`baseline.py`).

A suppressed finding moves from `ScanResult.findings` to
`ScanResult.suppressed` with its `suppression` set, so every count, score,
report and gate that reads `findings` reads only open findings without a
change. Notices about the suppressions themselves (a malformed comment, an
expired or unused waiver, stale baseline entries) go to `ScanResult.notices`.

`aak scan --no-suppressions` turns all three off: for a repository you did not
write, its own comments and config are its author's claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit.models import Finding, Notice, ScanResult, Suppression
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint
from agent_audit_kit.suppression import inline as _inline
from agent_audit_kit.suppression.inline import Directive
from agent_audit_kit.suppression.baseline import Baseline, BaselineKey, finding_key, load_baseline, write_baseline
from agent_audit_kit.suppression.policy import inline_allowed, never_suppressed
from agent_audit_kit.suppression.waivers import Waiver, normalize_path, parse_waivers

__all__ = [
    "EXPIRING_DAYS",
    "LONG_DAYS",
    "SuppressionSettings",
    "apply_project_suppressions",
    "apply_suppressions",
    "load_suppression_settings",
    "write_baseline",
]

#: A waiver ending within this many days gets a note.
EXPIRING_DAYS = 14
#: A waiver ending further out than this gets a note: acceptance is meant to be revisited.
LONG_DAYS = 365

_CONFIG_NAME = ".agent-audit-kit.yml"


@dataclass(frozen=True)
class SuppressionSettings:
    """What one scan suppresses with. The default suppresses nothing but inline comments."""

    inline: bool = True
    waivers: tuple[Waiver, ...] = ()
    baseline: Baseline | None = None
    today: date | None = None
    #: Rules an org policy locks (`policy.merge.locked_rule_ids`): no comment,
    #: waiver or baseline suppresses them, as none does an incomplete run's.
    locked: frozenset[str] = frozenset()
    #: False under `--no-suppressions`: nothing may add a waiver or turn comments
    #: back on (a nested config's, `commands._policy_scan.clamp_suppressions`).
    enabled: bool = True
    #: `(directory, on)` for each nested config that sets `inline-suppressions`
    #: (`config_tree`): below that directory the nearest one decides, not `inline`.
    inline_scopes: tuple[tuple[str, bool], ...] = ()


def utc_today() -> date:
    """Today in UTC, the calendar every waiver's `expires` is read in."""
    return datetime.now(timezone.utc).date()


def load_suppression_settings(
    config: dict[str, Any],
    project_root: Path,
    *,
    baseline_path: str | None = None,
    baseline_from_config: bool = False,
    no_suppressions: bool = False,
    today: date | None = None,
    config_name: str = _CONFIG_NAME,
) -> SuppressionSettings:
    """Validate the config's suppression keys and load the baseline.

    ``baseline_path`` is the baseline to use: as given on the command line, or,
    when ``baseline_from_config``, the config's `baseline` value, which is read
    relative to ``project_root``. With ``no_suppressions`` nothing is read and
    nothing is suppressed.

    Raises:
        ValueError: a malformed `waivers` entry, an `inline-suppressions` value
            that is not true or false, or a baseline that cannot be read.
    """
    if no_suppressions:
        return SuppressionSettings(inline=False, today=today, enabled=False)
    inline = config.get("inline-suppressions", True)
    if not isinstance(inline, bool):
        raise ValueError(f"inline-suppressions in {config_name} must be true or false (got {inline!r})")
    baseline = None
    if baseline_path:
        target = project_root / baseline_path if baseline_from_config else Path(baseline_path)
        baseline = load_baseline(target, baseline_path)
    return SuppressionSettings(
        inline=inline,
        waivers=parse_waivers(config.get("waivers"), config_name),
        baseline=baseline,
        today=today,
    )


class _Run:
    """The state of one pass over a result's findings."""

    def __init__(self, project_root: Path, settings: SuppressionSettings, cache: LineCache) -> None:
        self.project_root = project_root
        self.settings = settings
        self.cache = cache
        self.today = settings.today or utc_today()
        self.used: set[tuple[str, int]] = set()
        self.inline_by_dir = dict(settings.inline_scopes)
        self.notices: dict[tuple[str, str, str, int | None], Notice] = {}
        self.left = settings.baseline.remaining() if settings.baseline else None
        #: Findings the baseline accepted whose entry gave no reason.
        self.unexplained = 0
        self.by_rule: dict[str, list[Waiver]] = {}
        for waiver in settings.waivers:
            self.by_rule.setdefault(waiver.rule, []).append(waiver)

    def note(self, notice: Notice) -> None:
        self.notices.setdefault((notice.kind, notice.message, notice.path, notice.line), notice)

    def decide(self, finding: Finding) -> Suppression | None:
        """The suppression for one finding, accepted or rejected, or None."""
        decided = self._waiver(finding)
        if decided is not None:
            return decided
        if self._inline_on(finding.file_path):
            decided = self._inline(finding)
            if decided is not None:
                return decided
        return self._baseline(finding)

    def _inline_on(self, file_path: str) -> bool:
        """`inline-suppressions` for this file: the nearest nested config's, else the root's."""
        if self.inline_by_dir:
            directory = normalize_path(file_path).rpartition("/")[0]
            while directory:
                if directory in self.inline_by_dir:
                    return self.inline_by_dir[directory]
                directory = directory.rpartition("/")[0]
        return self.settings.inline

    def _waiver(self, finding: Finding) -> Suppression | None:
        candidates = self.by_rule.get(finding.rule_id)
        if not candidates:
            return None
        matched = [w for w in candidates if w.matches(finding.rule_id, finding.file_path, lambda: partial_fingerprint(finding, self.cache))]
        active = [w for w in matched if w.active(self.today)]
        chosen, status = (active[0], "accepted") if active else ((matched[0], "rejected") if matched else (None, ""))
        if chosen is None:
            return None
        self.used.add((chosen.source, chosen.index))
        return Suppression(
            "waiver", status, chosen.reason, chosen.label,
            owner=chosen.owner, expires=chosen.expires.isoformat(), ticket=chosen.ticket,
        )

    def _inline(self, finding: Finding) -> Suppression | None:
        target = _inline.inline_target(finding, self.project_root)
        lines = self.cache.file_lines(target) if target is not None else None
        if not lines or finding.line_number is None or finding.line_number > len(lines):
            return None
        leaders = _inline.leaders_for(finding.file_path)
        if not leaders:
            unread = _inline.unreadable_notice(finding, lines)
            if unread is not None:
                self.note(unread)
            return None
        for directive in _inline.directives_for(lines, finding.line_number, leaders):
            accepted = self._judge(finding, directive)
            if accepted is not None:
                return accepted
        return None

    def _judge(self, finding: Finding, directive: Directive) -> Suppression | None:
        where = (finding.file_path, directive.line)
        if directive.error:
            self.note(Notice("inline-invalid", f"aak-ignore suppresses nothing: {directive.error}", *where))
            return None
        for rule_id in directive.rule_ids:
            problem = _unknown_rule(rule_id)
            if problem:
                self.note(Notice("inline-invalid", f"aak-ignore names {problem}", *where))
        if finding.rule_id not in directive.rule_ids:
            return None
        if not inline_allowed(finding.rule_id):
            self.note(Notice(
                "inline-content-rule",
                f"aak-ignore cannot suppress {finding.rule_id}: it judges text an agent reads or a "
                f"malware feed's verdict, which could carry its own comment; add a waiver to {_CONFIG_NAME}",
                *where,
            ))
            return None
        source = f"{finding.file_path}:{directive.line}"
        return Suppression("inline", "accepted", directive.reason, source, path=finding.file_path, line=directive.line)

    def _baseline(self, finding: Finding) -> Suppression | None:
        if self.left is None or self.settings.baseline is None:
            return None
        key = finding_key(finding, self.cache)
        if self.left[key] <= 0:
            return None
        self.left[key] -= 1
        source = self.settings.baseline.source
        reason = self.settings.baseline.reasons.get(key)
        if not reason:
            self.unexplained += 1
        return Suppression("baseline", "accepted", reason or f"accepted in the baseline {source}", source)


def _unknown_rule(rule_id: str) -> str:
    """Why a directive's id names no rule ('' when it names one)."""
    from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS
    from agent_audit_kit.rules.lookup import lookup

    if lookup(rule_id) is not None:
        return ""
    retired = RETIRED_RULE_IDS.get(rule_id)
    if retired is not None:
        return f"{rule_id}, which was retired in {retired.last_release} and reports nothing"
    return f"{rule_id}, which is not a rule id this release knows"


def apply_suppressions(
    result: ScanResult,
    project_root: Path,
    settings: SuppressionSettings,
    *,
    line_cache: LineCache | None = None,
    narrowed: bool = False,
) -> list[tuple[BaselineKey, int]]:
    """Move suppressed findings out of `result.findings` and record notices.

    ``narrowed`` says the run did not evaluate every rule or file (`--rules`,
    `--exclude-rules`, `--diff`, a preset), so a waiver or baseline entry that
    matched nothing may simply not have been tested: no unused-waiver or
    stale-baseline notice is raised then.

    Returns:
        Each baseline key left unmatched with how many of its count are left,
        for `-v` (empty when ``narrowed``).
    """
    run = _Run(project_root, settings, line_cache if line_cache is not None else LineCache(project_root))
    kept: list[Finding] = []
    for finding in result.findings:
        locked = never_suppressed(finding.rule_id) or finding.rule_id in settings.locked
        decided = None if locked else run.decide(finding)
        if decided is not None:
            finding.suppression = decided
        (result.suppressed if decided is not None and decided.status == "accepted" else kept).append(finding)
    result.findings = kept
    if settings.baseline is not None:
        result.baseline_file = settings.baseline.source
    _waiver_notices(run, narrowed)
    stale = sorted((key, count) for key, count in (run.left or {}).items() if count > 0)
    if narrowed:
        stale = []
    unmatched = sum(count for _key, count in stale)
    if unmatched and settings.baseline is not None:
        run.note(Notice(
            "baseline-stale",
            f"{unmatched} baseline entr{'y' if unmatched == 1 else 'ies'} in {settings.baseline.source} no "
            "longer match a finding; re-run --create-baseline to prune them",
            settings.baseline.source,
        ))
    if run.unexplained and settings.baseline is not None:
        run.note(_no_reason_notice(run.unexplained, settings.baseline))
    result.notices.extend(run.notices.values())
    return stale


def _no_reason_notice(count: int, baseline: Baseline) -> Notice:
    """One note for the findings the baseline accepted without a reason."""
    shown = f"{count} finding{'' if count == 1 else 's'} the baseline {baseline.source} accepted"
    fix = (
        "a SARIF baseline has no place for one; write a baseline-v1 file with --create-baseline and add them there"
        if baseline.sarif
        else 'add a "reason" to their entries, so a reviewer can see why each was accepted'
    )
    return Notice("baseline-no-reason", f"{shown} {'has' if count == 1 else 'have'} no reason; {fix}", baseline.source)


def _waiver_notices(run: _Run, narrowed: bool) -> None:
    today = run.today
    for waiver in run.settings.waivers:
        days = (waiver.expires - today).days
        where = f"{waiver.label} ({waiver.rule})"
        if days < 0:
            run.note(Notice(
                "waiver-expired",
                f"{where} expired on {waiver.expires.isoformat()}; its findings are reported again. "
                f"Renew it with {waiver.owner} or fix the finding",
            ))
        elif days <= EXPIRING_DAYS:
            run.note(Notice("waiver-expiring", f"{where} expires on {waiver.expires.isoformat()}, in {days} day(s)"))
        elif days > LONG_DAYS:
            run.note(Notice(
                "waiver-long",
                f"{where} runs to {waiver.expires.isoformat()}, more than {LONG_DAYS} days out; "
                "a shorter date gets the acceptance revisited",
            ))
        if days >= 0 and (waiver.source, waiver.index) not in run.used and not narrowed:
            run.note(Notice("waiver-unused", f"{where} matched no finding in this scan; remove it if the risk is gone"))


def apply_project_suppressions(
    result: ScanResult,
    project_root: Path,
    *,
    today: date | None = None,
    adjust: Callable[[SuppressionSettings], SuppressionSettings] | None = None,
) -> None:
    """What `aak scan` would suppress in `project_root` by default: its
    `aak-ignore` comments and its `.agent-audit-kit.yml` waivers and baseline.

    For `aak score`, `aak notify` and the editor diagnostics, so they agree
    with `aak scan`. `adjust` changes the settings before they apply: an org
    policy's locked rules and waiver bounds (`commands._policy_scan.clamp_suppressions`).
    Raises ValueError as `load_suppression_settings` does.
    """
    from agent_audit_kit.commands._common import _load_config

    config = _load_config(None, project_root)
    baseline = config.get("baseline")
    if baseline is not None and not isinstance(baseline, str):
        raise ValueError(f"baseline in {_CONFIG_NAME} must be a path")
    settings = load_suppression_settings(
        config, project_root, baseline_path=baseline, baseline_from_config=True, today=today,
    )
    if adjust is not None:
        settings = adjust(settings)
    apply_suppressions(result, project_root, settings)

