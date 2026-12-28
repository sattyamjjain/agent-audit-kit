"""The baseline: every finding a project accepted at one point, matched by fingerprint.

`aak scan PATH --create-baseline FILE` writes it; `--baseline FILE` (or
`baseline: FILE` in `.agent-audit-kit.yml`) suppresses each current finding that
is in it, so a team adopting AAK on an existing repository gates only on what
is new from then on.

A finding is keyed on its rule, its path and its fingerprint (SARIF's
`primaryLocationLineHash`: the flagged line's text and the rule id), not on its
line number, so code added above a finding does not reopen it, while an edit to
the flagged line does. The keys form a multiset: an entry with `count` 2 covers
two findings with the same key (two identical flagged lines in one file), and a
third is new. `aak diff` keys on the line number as well; that is the documented
difference between the two.

The file is `baseline-v1` (`schema/baseline-v1.schema.json`): deterministic,
sorted, one entry per line and no timestamp, so re-creating it for an unchanged
project writes the same bytes and a review diff shows one line per accepted
finding. A SARIF file from an earlier `--format sarif` run is read too.

An entry may carry a `reason`, which a reviewer writes by hand: why the finding
was accepted. It becomes the suppression's justification in every report, in
place of "accepted in the baseline FILE", and re-creating the file over itself
keeps the reason of every entry still found. A finding the baseline accepted
without one draws a note, never a failure.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit._output_file import write_output
from agent_audit_kit import __version__
from agent_audit_kit.models import Finding, ScanResult
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint
from agent_audit_kit.scanners._helpers import loads_json, read_text_capped
from agent_audit_kit.suppression.policy import never_suppressed
from agent_audit_kit.suppression.waivers import normalize_path

__all__ = [
    "BASELINE_MAX_BYTES",
    "BASELINE_SCHEMA_VERSION",
    "Baseline",
    "BaselineKey",
    "baseline_entries",
    "load_baseline",
    "render_baseline",
    "write_baseline",
]

BASELINE_SCHEMA_VERSION = "baseline-v1"

#: A baseline larger than this is refused (exit 2) rather than read.
BASELINE_MAX_BYTES = 32 * 1024 * 1024

FINGERPRINT_FORMULA = (
    "sha256(line text + NUL + rule id); sha256(rule id:path:line) when the line cannot be read"
)

#: (rule id, path with `/` separators, fingerprint)
BaselineKey = tuple[str, str, str]

_ENTRY_KEYS = ("ruleId", "path", "fingerprint", "count", "severity", "line", "title")


@dataclass(frozen=True)
class Baseline:
    """A loaded baseline: how many findings each key accepts, and why.

    ``reasons`` holds the first non-blank `reason` given for a key; a key with
    none is not in it. ``sarif`` is true for a SARIF report read as a baseline,
    which has no place for a reason.
    """

    source: str
    counts: dict[BaselineKey, int] = field(default_factory=dict)
    reasons: dict[BaselineKey, str] = field(default_factory=dict)
    sarif: bool = False

    def remaining(self) -> Counter[BaselineKey]:
        """A fresh count to match one scan's findings against."""
        return Counter(self.counts)


def finding_key(finding: Finding, cache: LineCache) -> BaselineKey:
    """The key a finding is matched on."""
    return (finding.rule_id, normalize_path(finding.file_path), partial_fingerprint(finding, cache))


def load_baseline(path: Path, display: str | None = None) -> Baseline:
    """Read a `baseline-v1` file or a SARIF file.

    Raises:
        ValueError: the file is missing, unreadable, over `BASELINE_MAX_BYTES`,
            not JSON, neither format, or a SARIF without partial fingerprints.
            A configured baseline that vanished is a mistake to report, not a
            reason to report every finding as new.
    """
    shown = display or str(path)
    try:
        text = read_text_capped(path, BASELINE_MAX_BYTES)
    except OSError as exc:
        raise ValueError(f"baseline {shown}: cannot be read ({exc.strerror or exc})") from None
    except UnicodeDecodeError:
        raise ValueError(f"baseline {shown}: is not UTF-8 text") from None
    try:
        doc = loads_json(text, None)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"baseline {shown}: is not valid JSON ({exc})") from None
    if isinstance(doc, dict) and doc.get("schemaVersion") == BASELINE_SCHEMA_VERSION:
        counts, reasons = _baseline_entries(doc, shown)
        return Baseline(shown, counts, reasons)
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        return Baseline(shown, _sarif_counts(doc, shown), sarif=True)
    raise ValueError(
        f"baseline {shown}: neither a {BASELINE_SCHEMA_VERSION} file (from --create-baseline) nor a SARIF report"
    )


def _baseline_counts(doc: dict[str, Any], shown: str) -> dict[BaselineKey, int]:
    """How many findings each key accepts (the config gate compares these)."""
    return _baseline_entries(doc, shown)[0]


def _baseline_entries(doc: dict[str, Any], shown: str) -> tuple[dict[BaselineKey, int], dict[BaselineKey, str]]:
    """Each key's count, and the first non-blank `reason` given for it."""
    entries = doc.get("findings")
    if not isinstance(entries, list):
        raise ValueError(f"baseline {shown}: findings must be a list")
    counts: Counter[BaselineKey] = Counter()
    reasons: dict[BaselineKey, str] = {}
    for index, entry in enumerate(entries):
        where = f"baseline {shown} findings[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where}: each entry must be an object")
        rule_id, file_path, fingerprint = entry.get("ruleId"), entry.get("path"), entry.get("fingerprint")
        count = entry.get("count", 1)
        if not (isinstance(rule_id, str) and isinstance(file_path, str) and isinstance(fingerprint, str)):
            raise ValueError(f"{where}: ruleId, path and fingerprint must be strings")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError(f"{where}: count must be a whole number, 1 or more")
        reason = entry.get("reason", "")
        if not isinstance(reason, str):
            raise ValueError(f"{where}: reason must be a string")
        key = (rule_id, normalize_path(file_path), fingerprint)
        counts[key] += count
        if reason.strip():
            reasons.setdefault(key, reason.strip())
    return dict(counts), reasons


def _sarif_counts(doc: dict[str, Any], shown: str) -> dict[BaselineKey, int]:
    """Results of a SARIF report, minus those it already shows as suppressed
    inline or by a waiver (they have their own mechanisms) and those `aak diff`
    marked resolved. A result the report's own baseline suppressed stays in, so
    a baseline carried forward through SARIF keeps what it accepted."""
    counts: Counter[BaselineKey] = Counter()
    for run in doc["runs"]:
        results = run.get("results") if isinstance(run, dict) else None
        for result in results if isinstance(results, list) else ():
            if not isinstance(result, dict) or _skip_sarif_result(result):
                continue
            fingerprint = (result.get("partialFingerprints") or {}).get("primaryLocationLineHash")
            if not isinstance(fingerprint, str):
                raise ValueError(
                    f"baseline {shown}: a SARIF result has no partialFingerprints.primaryLocationLineHash "
                    "(written with --fingerprint-strategy disabled?); write the baseline with --create-baseline"
                )
            location = ((result.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}
            uri = (location.get("artifactLocation") or {}).get("uri", "")
            counts[(str(result.get("ruleId", "")), normalize_path(str(uri)), fingerprint)] += 1
    return dict(counts)


def _skip_sarif_result(result: dict[str, Any]) -> bool:
    if never_suppressed(str(result.get("ruleId", ""))):
        return True
    if (result.get("properties") or {}).get("aak_diff_state") == "newly_resolved":
        return True
    for entry in result.get("suppressions") or ():
        if isinstance(entry, dict) and entry.get("status", "accepted") == "accepted":
            if (entry.get("properties") or {}).get("aakKind") != "baseline":
                return True
    return False


def baseline_entries(result: ScanResult, cache: LineCache) -> list[dict[str, Any]]:
    """One entry per key among the open findings, sorted by path, rule and fingerprint.

    Every severity; never a finding that records an incomplete run, and never
    one already suppressed (those are in `result.suppressed`, not `findings`).
    """
    grouped: dict[BaselineKey, list[Finding]] = {}
    for finding in result.findings:
        if not never_suppressed(finding.rule_id):
            grouped.setdefault(finding_key(finding, cache), []).append(finding)
    entries = []
    for (rule_id, file_path, fingerprint), findings in sorted(grouped.items(), key=lambda kv: (kv[0][1], kv[0][0], kv[0][2])):
        first = findings[0]
        entries.append({
            "ruleId": rule_id,
            "path": file_path,
            "fingerprint": fingerprint,
            "count": len(findings),
            "severity": first.severity.value,
            "line": first.line_number,
            "title": first.title,
        })
    return entries


def _earlier_reasons(path: Path) -> dict[BaselineKey, str]:
    """The reasons in a baseline-v1 file already at `path`, which re-creating it keeps.

    Anything else there (no file, a SARIF report, a file that does not load) has
    none to keep, and is overwritten as before.
    """
    if not path.is_file():
        return {}
    try:
        return load_baseline(path).reasons
    except ValueError:
        return {}


def render_baseline(entries: list[dict[str, Any]]) -> str:
    """The file's text: a fixed header, then one entry per line."""
    head = {
        "schemaVersion": BASELINE_SCHEMA_VERSION,
        "tool": "AgentAuditKit",
        "aakVersion": __version__,
        "fingerprintFormula": FINGERPRINT_FORMULA,
    }
    lines = ["{"] + [f"  {json.dumps(key)}: {json.dumps(value)}," for key, value in head.items()]
    if not entries:
        return "\n".join(lines + ['  "findings": []', "}"]) + "\n"
    lines.append('  "findings": [')
    keys = (*_ENTRY_KEYS, "reason")
    rows = [json.dumps({key: entry[key] for key in keys if key in entry}, ensure_ascii=False) for entry in entries]
    lines.extend(f"    {row}," for row in rows[:-1])
    lines.append(f"    {rows[-1]}")
    return "\n".join(lines + ["  ]", "}"]) + "\n"


def write_baseline(
    result: ScanResult, project_root: Path, path: Path, *, line_cache: LineCache | None = None,
) -> tuple[int, int]:
    """Write the open findings of `result` to `path`.

    An entry whose key the file at `path` already gave a reason keeps it, so
    re-creating a baseline to prune it does not drop what a reviewer wrote.

    Returns:
        How many findings the file holds, and how many reasons it kept.
    """
    cache = line_cache if line_cache is not None else LineCache(project_root)
    entries = baseline_entries(result, cache)
    earlier = _earlier_reasons(path)
    kept = 0
    for entry in entries:
        reason = earlier.get((entry["ruleId"], entry["path"], entry["fingerprint"]))
        if reason:
            entry["reason"] = reason
            kept += 1
    write_output(path, render_baseline(entries), project_root)
    return sum(entry["count"] for entry in entries), kept
