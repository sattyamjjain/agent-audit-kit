"""Shared pieces of the blind-adjudication tooling, stdlib only.

Two measurements hand their findings to a human: the instruction-file
false-positive slice (``false_positive/instruction_files/``) and the AAK-MCP-001
sample (``aak_mcp_001/``). Both write a blind sheet outside the repository,
import the verdicts a person fills in, compare two raters, and publish a status
on their RESULTS.md. What they share lives here:

* ``cohen_kappa`` and ``agreement``: inter-rater agreement, for two people or
  for a person and the proposals someone wrote down before they judged;
* the RESULTS.md section helpers: ``section_text``, ``replace_section`` and
  ``section_sha256``. The hash pins a pre-registered decision rule: an import
  records it, and a check fails if the rule's words change afterwards, so a
  rule cannot be fitted to the verdicts it decides on;
* ``inside_repo``: a sheet holds third-party text, so it is written, and read
  back, only outside the repository.

No verdict is ever computed here. Every function either reads a person's
verdicts or reports on them.

The AAK-MCP-001 modules load this file by path (``benchmarks/`` is not a
package, and its directories reuse module names), so it defines no dataclass:
a module executed without a ``sys.modules`` entry cannot build one.
"""

from __future__ import annotations

import csv
import hashlib
import re
from collections import Counter
from pathlib import Path
from typing import Any, Hashable, Iterable, Mapping, TypeVar

REPO_ROOT = Path(__file__).resolve().parent.parent

_HEADING_RE = re.compile(r"^(#{1,6})\s")
_FENCE_RE = re.compile(r"^\s{0,3}(```|~~~)")
K = TypeVar("K", bound=Hashable)


# ---------------------------------------------------------------------------
# Inter-rater agreement
# ---------------------------------------------------------------------------


def cohen_kappa(pairs: Iterable[tuple[str, str]]) -> float | None:
    """Cohen's kappa for two raters over the same items.

    ``kappa = (p_o - p_e) / (1 - p_e)``: observed agreement corrected for the
    agreement the two raters' own label frequencies would produce by chance.
    1 is perfect agreement, 0 is chance level, below 0 is worse than chance.

    Args:
        pairs: ``(first rater's label, second rater's label)`` per item.

    Returns:
        Kappa, or None when it is undefined: both raters gave every item one
        and the same label, so chance agreement is already 1.

    Raises:
        ValueError: With no pairs.
    """
    items = list(pairs)
    n = len(items)
    if n == 0:
        raise ValueError("kappa needs at least one item rated by both raters")
    agree = sum(1 for a, b in items if a == b)
    first = Counter(a for a, _ in items)
    second = Counter(b for _, b in items)
    chance = sum(first[k] * second[k] for k in first)  # p_e * n * n, kept integral
    if chance == n * n:
        return None
    return (agree * n - chance) / (n * n - chance)


def agreement(first: Mapping[K, str], second: Mapping[K, str]) -> dict[str, Any]:
    """Compare two raters on the items both of them rated.

    Args:
        first: Item key to the first rater's label.
        second: Item key to the second rater's label.

    Returns:
        ``n`` items rated by both, ``agree`` of them alike, ``kappa`` (None
        when undefined or when no item was rated by both), ``disagreements``
        as ``(key, first, second)`` in key order, and how many items only one
        side rated.
    """
    common = sorted(set(first) & set(second), key=repr)
    kappa = cohen_kappa((first[k], second[k]) for k in common) if common else None
    return {
        "n": len(common),
        "agree": sum(1 for k in common if first[k] == second[k]),
        "kappa": kappa,
        "disagreements": [(k, first[k], second[k]) for k in common if first[k] != second[k]],
        "only_first": len(set(first) - set(second)),
        "only_second": len(set(second) - set(first)),
    }


def format_kappa(kappa: float | None) -> str:
    """Two decimals, or a word for the undefined case."""
    return "undefined (one label throughout)" if kappa is None else f"{kappa:.2f}"


# ---------------------------------------------------------------------------
# RESULTS.md sections
# ---------------------------------------------------------------------------


def _headings(text: str) -> list[tuple[int, int, str]]:
    """``(offset, level, line)`` of each Markdown heading outside fenced code."""
    out: list[tuple[int, int, str]] = []
    offset = 0
    fence: str | None = None
    for line in text.splitlines(keepends=True):
        fm = _FENCE_RE.match(line)
        if fm:
            fence = None if fence == fm.group(1) else (fence or fm.group(1))
        elif fence is None:
            hm = _HEADING_RE.match(line)
            if hm:
                out.append((offset, len(hm.group(1)), line.rstrip("\n")))
        offset += len(line)
    return out


def section_bounds(text: str, heading: re.Pattern[str]) -> tuple[int, int] | None:
    """Start and end offsets of the first section whose heading line matches.

    A section runs from its heading to the next heading of the same or a
    higher level (fewer ``#``), or to the end of the text. Headings inside
    fenced code blocks (a ``# comment`` in a bash block) are not headings.
    """
    heads = _headings(text)
    for i, (start, level, line) in enumerate(heads):
        if heading.search(line):
            end = next((o for o, lv, _ in heads[i + 1:] if lv <= level), len(text))
            return start, end
    return None


def section_text(text: str, heading: re.Pattern[str]) -> str | None:
    """The section's text, heading line included, or None when absent."""
    bounds = section_bounds(text, heading)
    return None if bounds is None else text[bounds[0]:bounds[1]]


def section_sha256(text: str, heading: re.Pattern[str]) -> str | None:
    """SHA-256 of the section with its whitespace collapsed, or None.

    Collapsing whitespace lets the section be re-wrapped without moving the
    hash; changing, adding or removing a word moves it.
    """
    body = section_text(text, heading)
    if body is None:
        return None
    return hashlib.sha256(" ".join(body.split()).encode("utf-8")).hexdigest()


def replace_section(text: str, heading: re.Pattern[str], new_section: str) -> str:
    """The text with the matching section replaced by ``new_section``.

    Raises:
        ValueError: When no heading matches.
    """
    bounds = section_bounds(text, heading)
    if bounds is None:
        raise ValueError(f"no section heading matches {heading.pattern!r}")
    start, end = bounds
    body = new_section.rstrip("\n") + "\n"
    if end < len(text):
        body += "\n"
    return text[:start] + body + text[end:]


# ---------------------------------------------------------------------------
# Sheets
# ---------------------------------------------------------------------------


def inside_repo(path: Path, repo: Path = REPO_ROOT) -> bool:
    """Whether ``path``, with symlinks resolved, lies inside ``repo``."""
    try:
        path.resolve().relative_to(repo.resolve())
    except ValueError:
        return False
    return True


def read_sheet(path: Path, required: Iterable[str]) -> list[dict[str, str]]:
    """The rows of a filled CSV sheet, every cell a stripped string.

    Raises:
        ValueError: When the header lacks a required column.
    """
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in required if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path.name}: the sheet has no {', '.join(missing)} column")
        return [{k: (v or "").strip() for k, v in row.items() if k is not None} for row in reader]
