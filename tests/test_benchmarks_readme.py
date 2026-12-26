"""benchmarks/README.md repeats each benchmark's headline, and nothing checked it.

Until December 2026 that page quoted the benign-slice false-positive rate as "2/4 = 50%" on a
368-config slice, months after `benchmarks/false_positive/RESULTS.md` had moved to 0 of 1 on 535
configs. `scripts/check_fp_results_page.py` guarded RESULTS.md; this page sat one directory up and
nothing read it.

Now the headlines sit between `benchmark-headlines` markers, and each bullet links the RESULTS.md
it summarises. Every number in a bullet must be one of that benchmark's own figures, read from its
`results.json` (or, for determinism, from the table its generator writes), and every date in it must
appear on that RESULTS.md. A number that is neither is a stale or invented figure.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest

from benchmarks.false_positive.stats import pct, wilson_interval

REPO = Path(__file__).resolve().parent.parent
BENCH = REPO / "benchmarks"
README = BENCH / "README.md"

_BLOCK_RE = re.compile(r"<!-- benchmark-headlines:start -->(.*?)<!-- benchmark-headlines:end -->", re.S)
_LINK_RE = re.compile(r"\]\(([\w/]+/RESULTS\.md)\)")
_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
# A number not glued to a word or a version string; "95% CI" names the confidence level, not a result.
_NUMBER_RE = re.compile(r"(?<![\w.])(\d[\d,]*(?:\.\d+)?%?)(?![\d%])(?!\s*CI\b)")


def _int(value: int) -> str:
    return str(int(value))


def _rate_figures(cell: dict) -> set[str]:
    """k, n, the rate and both Wilson ends of an MCPTox ``{k, n, rate, wilson95}`` cell."""
    low, high = cell["wilson95"]
    return {_int(cell["k"]), _int(cell["n"]), pct(cell["rate"]), pct(low), pct(high)}


def _false_positive() -> set[str]:
    folder = BENCH / "false_positive"
    results = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    verdicts = json.loads((folder / "adjudication.json").read_text(encoding="utf-8"))["verdicts"]
    fps = sum(1 for v in verdicts if v.get("verdict") == "false_positive")
    adjudicated = len(verdicts)
    low, high = wilson_interval(fps, adjudicated)
    return {
        _int(results["benign_slice_n"]),
        _int(results["high_critical_findings"]),
        _int(results["configs_with_high_critical"]),
        _int(fps),
        _int(adjudicated - fps),
        _int(adjudicated),
        pct(fps / adjudicated if adjudicated else 0.0),
        pct(low),
        pct(high),
        pct(float(results["high_critical_config_rate"])),
    }


def _instruction_files() -> set[str]:
    results = json.loads((BENCH / "false_positive" / "instruction_files" / "results.json").read_text(encoding="utf-8"))
    figures = {
        _int(results[key])
        for key in ("slice_n", "files_scanned", "high_critical_findings", "repos_with_high_critical", "total_findings")
    }
    for key in ("slice_n_by_split", "high_critical_by_split"):
        figures |= {_int(v) for v in results[key].values()}
    return figures


def _mcptox() -> set[str]:
    measurement = json.loads((BENCH / "mcptox" / "results.json").read_text(encoding="utf-8"))["measurement"]
    figures: set[str] = set()
    for side in ("malicious", "benign"):
        figures |= _rate_figures(measurement[side]["any_rule"])
        figures |= _rate_figures(measurement[side]["tool_poisoning"])
        for cell in measurement[side]["at_or_above"].values():
            figures |= _rate_figures(cell)
    return figures


def _determinism() -> set[str]:
    """The first number in each value cell of the generated table, the wall-clock row excepted."""
    figures: set[str] = set()
    for line in (BENCH / "determinism" / "RESULTS.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 2 or "wall-clock" in cells[0]:
            continue
        m = re.search(r"\d[\d,]*", cells[1])
        if m and not cells[1].startswith("`"):
            figures.add(m.group(0).replace(",", ""))
    return figures


FIGURES: dict[str, Callable[[], set[str]]] = {
    "false_positive/RESULTS.md": _false_positive,
    "false_positive/instruction_files/RESULTS.md": _instruction_files,
    "mcptox/RESULTS.md": _mcptox,
    "determinism/RESULTS.md": _determinism,
}


def _bullets(text: str) -> list[str]:
    block = _BLOCK_RE.search(text)
    assert block, "benchmarks/README.md lost its benchmark-headlines markers"
    return [b.strip() for b in re.split(r"(?m)^- ", block.group(1)) if b.strip()]


def disagreements(text: str) -> list[str]:
    """One message per headline number or date that its benchmark's own files do not hold."""
    problems: list[str] = []
    for bullet in _bullets(text):
        link = _LINK_RE.search(bullet)
        if not link or link.group(1) not in FIGURES:
            problems.append(f"no known RESULTS.md link in headline: {bullet[:70]!r}")
            continue
        page = (BENCH / link.group(1)).read_text(encoding="utf-8")
        allowed = FIGURES[link.group(1)]()
        body = bullet.replace(link.group(0), "]")
        for date in _DATE_RE.findall(body):
            if date not in page:
                problems.append(f"{link.group(1)}: date {date} does not appear on that page")
        body = _DATE_RE.sub(" ", body)
        for m in _NUMBER_RE.finditer(body):
            token = m.group(1)
            figure = token if token.endswith("%") else token.replace(",", "")
            if figure not in allowed:
                problems.append(f"{link.group(1)}: {token} is not one of its figures {sorted(allowed)}")
    return problems


def test_every_headline_number_is_its_benchmarks_own() -> None:
    assert disagreements(README.read_text(encoding="utf-8")) == []


def test_every_headline_links_a_known_benchmark() -> None:
    links = [_LINK_RE.search(b) for b in _bullets(README.read_text(encoding="utf-8"))]
    assert all(links) and {m.group(1) for m in links if m} == set(FIGURES)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("raises 0 HIGH/CRITICAL", "raises 2/4 = 50% HIGH/CRITICAL"),  # 2/4: the figure the page carried until December 2026
        ("534-config", "368-config"),
        ("run 2026-12-26", "run 2026-12-27"),
        ("926 / 1,348", "962 / 1,348"),
        ("20 of 20 runs", "20 of 21 runs"),
        ("29 HIGH/CRITICAL", "28 HIGH/CRITICAL"),
        ("(2026-10-12)", "(2026-10-13)"),
    ],
)
def test_a_planted_wrong_figure_fails(old: str, new: str) -> None:
    text = README.read_text(encoding="utf-8")
    assert old in text, f"fixture string {old!r} no longer on the page; update this test"
    assert disagreements(text.replace(old, new, 1))


def test_the_old_figure_is_gone() -> None:
    text = README.read_text(encoding="utf-8")
    assert "2/4" not in text and "368-config" not in text
