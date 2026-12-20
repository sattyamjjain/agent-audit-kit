"""The Index method page states the numbers the code uses.

docs/explanation/index-method.md quotes the crawl's limits, the search queries,
the severity points and both letter scales. Each is a number someone will quote
when a grade is disputed, so each is read here from the code that decides it:
a change to `score_to_grade`, `compute_score`, `_SEVERITY_PENALTY`, the crawl
step or the search queries fails this file until the page says the same. The
two other pages that print a letter table (the scoring explanation and the
server-author guide) are held to the same functions.
"""

from __future__ import annotations

import importlib.util
import inspect
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml

from agent_audit_kit.models import Severity
from agent_audit_kit.scoring import compute_score

ROOT = Path(__file__).resolve().parent.parent
METHOD = ROOT / "docs" / "explanation" / "index-method.md"
SCORING = ROOT / "docs" / "explanation" / "scoring.md"
GUIDE = ROOT / "docs" / "guides" / "secure-your-mcp-server.md"
POLICY = ROOT / "docs" / "disclosure-policy.md"
WORKFLOW = ROOT / ".github" / "workflows" / "mcp-security-index.yml"

_TWO_SCALE_ROW = re.compile(r"^\| ([ABCDF]) \| ([^|]+?) \| ([^|]+?) \|$", re.MULTILINE)
_ONE_SCALE_ROW = re.compile(r"^\| ([ABCDF]) \| ([^|]+?) \|$", re.MULTILINE)
_POINTS_ROW = re.compile(r"^\| (CRITICAL|HIGH|MEDIUM|LOW|INFO) \| (\d+) \|$", re.MULTILINE)


def _load(name: str, rel: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # @dataclass looks its module up here
    spec.loader.exec_module(module)
    return module


index_builder = _load("index_builder_method_page", "benchmarks/index_builder.py")
crawler = _load("crawler_method_page", "benchmarks/crawler.py")


def _range(cell: str) -> tuple[int, int]:
    """'90 and above' -> (90, 100); '80 to 89' -> (80, 89); 'below 60' -> (0, 59)."""
    cell = cell.strip()
    if m := re.fullmatch(r"(\d+) and above", cell):
        return int(m.group(1)), 100
    if m := re.fullmatch(r"(\d+) to (\d+)", cell):
        return int(m.group(1)), int(m.group(2))
    if m := re.fullmatch(r"below (\d+)", cell):
        return 0, int(m.group(1)) - 1
    raise AssertionError(f"cannot read a score range from {cell!r}")


def _letter_for(rows: dict[str, tuple[int, int]], score: int) -> str:
    hits = [letter for letter, (lo, hi) in rows.items() if lo <= score <= hi]
    assert len(hits) == 1, f"score {score} falls in {hits or 'no'} row(s) of the table"
    return hits[0]


def _aak_grade(score: int) -> str | None:
    """compute_score's letter for a score, built from LOW (2) and MEDIUM (5) findings."""
    penalty = 100 - score
    for mediums in range(penalty // 5 + 1):
        rest = penalty - 5 * mediums
        if rest % 2 == 0:
            findings = [SimpleNamespace(severity=Severity.MEDIUM)] * mediums
            findings += [SimpleNamespace(severity=Severity.LOW)] * (rest // 2)
            result = SimpleNamespace(findings=findings, score=None, grade=None)
            compute_score(result)  # type: ignore[arg-type]
            assert result.score == score
            return str(result.grade)
    return None  # 99 and 97 cannot be reached with these points


def _two_scale_table(path: Path) -> tuple[dict[str, tuple[int, int]], dict[str, tuple[int, int]]]:
    rows = _TWO_SCALE_ROW.findall(path.read_text(encoding="utf-8"))
    assert [r[0] for r in rows] == list("ABCDF"), f"{path.name}: expected one A-F letter table"
    return {r[0]: _range(r[1]) for r in rows}, {r[0]: _range(r[2]) for r in rows}


@pytest.mark.parametrize("page", [METHOD, GUIDE], ids=lambda p: p.name)
def test_index_column_is_score_to_grade(page: Path) -> None:
    index_rows, _ = _two_scale_table(page)
    for score in range(101):
        assert _letter_for(index_rows, score) == index_builder.score_to_grade(score), (
            f"{page.name}: score {score}"
        )


@pytest.mark.parametrize("page", [METHOD, GUIDE], ids=lambda p: p.name)
def test_aak_score_column_is_compute_score(page: Path) -> None:
    _, aak_rows = _two_scale_table(page)
    checked = 0
    for score in range(101):
        grade = _aak_grade(score)
        if grade is not None:
            assert _letter_for(aak_rows, score) == grade, f"{page.name}: score {score}"
            checked += 1
    assert checked == 99


def test_scoring_page_letters_are_compute_score() -> None:
    rows = _ONE_SCALE_ROW.findall(SCORING.read_text(encoding="utf-8"))
    assert [r[0] for r in rows] == list("ABCDF")
    table = {r[0]: _range(r[1]) for r in rows}
    for score in range(101):
        grade = _aak_grade(score)
        if grade is not None:
            assert _letter_for(table, score) == grade, f"score {score}"


def test_points_table_is_the_index_penalty_and_compute_score() -> None:
    rows = dict(_POINTS_ROW.findall(METHOD.read_text(encoding="utf-8")))
    assert {sev.lower(): int(points) for sev, points in rows.items()} == index_builder._SEVERITY_PENALTY
    for sev, points in rows.items():
        result = SimpleNamespace(findings=[SimpleNamespace(severity=Severity[sev])], score=None, grade=None)
        compute_score(result)  # type: ignore[arg-type]
        assert result.score == 100 - int(points), sev
    assert index_builder._score_from_severity_counts({"critical": 6}) == 0  # never below 0


def _crawl_step() -> str:
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = {s.get("name"): s for s in wf["jobs"]["snapshot"]["steps"]}
    return str(steps["Crawl public MCP servers"]["run"])


def test_crawl_limits_and_schedule_match_the_workflow() -> None:
    text = " ".join(METHOD.read_text(encoding="utf-8").split())
    run = _crawl_step()
    limit = re.search(r"--limit (\d+)", run)
    budget = re.search(r"--max-seconds (\d+)", run)
    assert limit and budget, run
    assert f"stops at {limit.group(1)} files or after {budget.group(1)} seconds" in text
    assert f"(`--limit {limit.group(1)} --max-seconds {budget.group(1)}`)" in text
    assert f"make the {limit.group(1)}" in text
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    cron = (wf.get("on") or wf.get(True))["schedule"][0]["cron"]
    minute, hour, _, _, weekday = cron.split()
    assert weekday == "1", cron
    assert f"every Monday at {int(hour):02d}:{int(minute):02d} UTC" in text


def test_search_queries_are_listed_in_order() -> None:
    names = [q.split("filename:", 1)[1] for q in crawler.SEARCH_QUERIES]
    assert all(q == f"mcpServers filename:{n}" for q, n in zip(crawler.SEARCH_QUERIES, names))
    listed = re.findall(r"^- `([^`]+)`$", METHOD.read_text(encoding="utf-8"), re.MULTILINE)
    assert listed == names
    text = METHOD.read_text(encoding="utf-8")
    assert "searches GitHub code for `mcpServers`" in " ".join(text.split())


def test_per_file_scan_timeout_matches_the_crawler() -> None:
    source = inspect.getsource(crawler.scan_config)
    timeout = re.search(r"timeout=(\d+)", source)
    assert timeout, "scan_config no longer passes a timeout"
    text = " ".join(METHOD.read_text(encoding="utf-8").split())
    assert f"prints nothing within {timeout.group(1)} seconds" in text


def test_embargo_days_match_the_builder() -> None:
    text = " ".join(METHOD.read_text(encoding="utf-8").split())
    assert f"{index_builder.EMBARGO_DAYS} days after the maintainer was privately notified" in text


def test_dispute_route_uses_the_notice_wording_and_names_the_log() -> None:
    policy = POLICY.read_text(encoding="utf-8")
    flat = " ".join(policy.split())
    assert "## Disputing a grade" in policy
    # The dispute reply promises exactly what the notice process promises: no clock.
    assert flat.count("best-effort, prioritised by severity, with no fixed clock") == 2
    assert "explanation/index-method.md#corrections" in policy
    assert "## Corrections" in METHOD.read_text(encoding="utf-8")
    assert "| 2026-12-19 |" in policy


def test_a_notice_follows_the_target_and_says_what_it_checked() -> None:
    """A notice AAK sends reads the target's own policy first, names the commit it was
    checked on, is confirmed and sent by a person, says what could not be reproduced and
    discloses AI help (LFD126, C21). The Index's own rules above it do not move (R4)."""
    policy = POLICY.read_text(encoding="utf-8")
    notice = policy.split("## Reporting to maintainers", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(notice.split())
    for phrase in (
        "`SECURITY.md` and threat model",
        "the commit SHA",
        "A person reads the file",
        "could not be built, run or reproduced",
        "`Assisted-by:`",
        "at most six sentences",
    ):
        assert phrase in flat, f"the notice steps no longer say {phrase!r}"
    assert "| 2026-12-20 |" in policy
