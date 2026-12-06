"""`sarif/fingerprints.py` writes the fingerprints `output/sarif.py` wrote in 0.6.39.

GitHub code scanning matches alerts on `partialFingerprints.primaryLocationLineHash`,
so a value that changes by one byte re-keys every alert every user has, and waivers
and baselines key on the same value. The three 0.6.39 functions are copied below
as the reference and compared with the module over every finding the examples
raise and over files built to split lines differently: CRLF, a lone CR, form feed,
vertical tab, U+2028 and the other characters `str.splitlines()` splits on but a
text-mode file does not, a file one byte over the size cap, a missing file, a line
past the end and no line at all.

Expected values are always computed here, never written as 64-hex literals.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, ScanResult, Severity
from agent_audit_kit.output import json_report, sarif
from agent_audit_kit.sarif import fingerprints
from agent_audit_kit.sarif.fingerprints import (
    FINGERPRINT_MAX_BYTES,
    LineCache,
    full_fingerprint,
    partial_fingerprint,
    partial_fingerprint_from_line,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples" / "vulnerable-configs"


# --- The 0.6.39 reference, copied from agent_audit_kit/output/sarif.py at v0.6.39 ---


def _old_build_fingerprint(finding: Finding) -> str:
    data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}:{finding.title}"
    return hashlib.sha256(data.encode()).hexdigest()


def _old_read_finding_line(finding: Finding, project_root: Path | None) -> str | None:
    if not finding.line_number or not finding.file_path:
        return None
    candidates: list[Path] = []
    if project_root:
        candidates.append(project_root / finding.file_path)
    candidates.append(Path(finding.file_path))
    for path in candidates:
        try:
            if not path.is_file():
                continue
            if path.stat().st_size > 2_000_000:
                return None
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, start=1):
                    if i == finding.line_number:
                        return line.rstrip("\r\n")
        except OSError:
            continue
    return None


def _old_build_partial_fingerprint(finding: Finding, line_content: str | None) -> str:
    if line_content is not None:
        data = f"{line_content}\0{finding.rule_id}"
    else:
        data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}"
    return hashlib.sha256(data.encode()).hexdigest()


def _old_partial(finding: Finding, project_root: Path | None) -> str:
    return _old_build_partial_fingerprint(finding, _old_read_finding_line(finding, project_root))


# --- helpers ---


def _finding(file_path: str, line: int | None, rule_id: str = "AAK-MCP-001") -> Finding:
    return Finding(
        rule_id=rule_id,
        title="a title",
        description="d",
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        file_path=file_path,
        line_number=line,
    )


def _assert_same(finding: Finding, root: Path | None, cache: LineCache) -> None:
    assert cache.line(finding.file_path, finding.line_number) == _old_read_finding_line(finding, root), (
        finding.file_path, finding.line_number,
    )
    assert partial_fingerprint(finding, cache) == _old_partial(finding, root)
    assert full_fingerprint(finding) == _old_build_fingerprint(finding)


# Each file is written in binary, so the line endings are exactly these bytes.
CRAFTED: dict[str, bytes] = {
    "crlf.txt": b"one\r\ntwo\r\nthree\r\n",
    "lone_cr.txt": b"one\rtwo\rthree",
    "mixed.txt": b"a\r\n\rb\n\r\nc\r",
    "form_feed.txt": b"a\x0cb\nc\x0cd\n",
    "vertical_tab.txt": b"a\x0bb\nc\n",
    "file_sep.txt": b"a\x1cb\x1dc\x1ed\nend\n",
    "nel.txt": "a\x85b\nc\n".encode("utf-8"),
    "u2028.txt": "a\u2028b\nc\u2029d\nend".encode("utf-8"),
    "no_final_newline.txt": b"x\ny",
    "only_newlines.txt": b"\n\n\n",
    "empty.txt": b"",
    "trailing_blank_lines.txt": b"x\n\n",
    "bad_utf8.txt": b"\xff\xfe ok\n\x80bad\n",
    "bom.txt": b"\xef\xbb\xbffirst\nsecond\n",
}


def _line_numbers(data: bytes) -> list[int | None]:
    upper = data.count(b"\n") + data.count(b"\r") + 3
    return [None, 0, -1, *range(1, upper + 1), 10_000]


def test_a_file_at_the_cap_is_still_read(tmp_path: Path) -> None:
    lines = FINGERPRINT_MAX_BYTES // 2
    (tmp_path / "cap.txt").write_bytes(b"y\n" * lines)
    assert (tmp_path / "cap.txt").stat().st_size == FINGERPRINT_MAX_BYTES
    cache = LineCache(tmp_path)
    assert cache.line("cap.txt", lines) == "y"
    for line in (1, 2, lines - 1, lines, lines + 1):
        _assert_same(_finding("cap.txt", line), tmp_path, cache)


@pytest.mark.parametrize("name", sorted(CRAFTED))
def test_crafted_files_match_the_0_6_39_values(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(CRAFTED[name])
    cache = LineCache(tmp_path)
    for line in _line_numbers(CRAFTED[name]):
        _assert_same(_finding(name, line), tmp_path, cache)


def test_a_file_over_the_cap_gets_the_location_hash(tmp_path: Path) -> None:
    (tmp_path / "big.txt").write_bytes(b"z" * (FINGERPRINT_MAX_BYTES + 1))
    cache = LineCache(tmp_path)
    finding = _finding("big.txt", 1)
    assert cache.line("big.txt", 1) is None
    _assert_same(finding, tmp_path, cache)
    expected = hashlib.sha256(f"{finding.rule_id}:big.txt:1".encode()).hexdigest()
    assert partial_fingerprint(finding, cache) == expected


def test_an_oversized_file_ends_the_search_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The old reader returned at once on an oversized file, without trying the
    same path relative to the working directory; the cache does the same."""
    root, cwd = tmp_path / "root", tmp_path / "cwd"
    root.mkdir()
    cwd.mkdir()
    (root / "f.txt").write_bytes(b"z" * (FINGERPRINT_MAX_BYTES + 1))
    (cwd / "f.txt").write_text("small\n", encoding="utf-8")
    monkeypatch.chdir(cwd)
    cache = LineCache(root)
    assert cache.line("f.txt", 1) is None
    _assert_same(_finding("f.txt", 1), root, cache)


def test_a_line_past_the_end_falls_through_to_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The old reader went on to `Path(file_path)` when the project's copy had no
    such line; the cache keeps that order."""
    root, cwd = tmp_path / "root", tmp_path / "cwd"
    root.mkdir()
    cwd.mkdir()
    (root / "f.txt").write_text("only line\n", encoding="utf-8")
    (cwd / "f.txt").write_text("one\ntwo\nthree\n", encoding="utf-8")
    monkeypatch.chdir(cwd)
    cache = LineCache(root)
    assert cache.line("f.txt", 3) == "three"
    for line in (1, 2, 3, 4):
        _assert_same(_finding("f.txt", line), root, cache)


def test_missing_files_directories_and_no_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "a_dir").mkdir()
    (tmp_path / "rel.txt").write_text("r1\nr2\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with_root, no_root = LineCache(tmp_path), LineCache(None)
    absolute = str(tmp_path / "rel.txt")
    for file_path in ("missing.txt", "a_dir", "rel.txt", absolute, ""):
        for line in (None, 0, 1, 2, 3):
            finding = _finding(file_path, line)
            _assert_same(finding, tmp_path, with_root)
            _assert_same(finding, None, no_root)


def test_every_finding_the_examples_raise_keeps_its_fingerprints() -> None:
    result = run_scan(EXAMPLES)
    assert len(result.findings) > 50, "the examples raised suspiciously few findings"
    cache = LineCache(EXAMPLES)
    read = 0
    for finding in result.findings:
        _assert_same(finding, EXAMPLES, cache)
        read += cache.line(finding.file_path, finding.line_number) is not None
    # Most findings name a line that exists, so this compares content hashes,
    # not only the location fallback.
    assert read > len(result.findings) // 2, (read, len(result.findings))


def test_the_cache_reads_each_file_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "a.json").write_text("1\n2\n3\n4\n", encoding="utf-8")
    (tmp_path / "b.json").write_text("x\n", encoding="utf-8")
    findings = [_finding("a.json", n) for n in (1, 2, 3, 4, 9)] + [_finding("b.json", 1), _finding("b.json", None)]
    result = ScanResult(findings=findings)

    opened: list[str] = []
    real_open = Path.open

    def counting_open(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        opened.append(self.name)
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", counting_open)
    cache = LineCache(tmp_path)
    json_report.format_results(result, project_root=tmp_path, line_cache=cache)
    sarif.format_results(result, project_root=tmp_path, line_cache=cache)
    assert sorted(opened) == ["a.json", "b.json"]

    opened.clear()
    sarif.format_results(result, project_root=tmp_path)
    assert sorted(opened) == ["a.json", "b.json"], "a SARIF report without a cache still reads each file once"


def test_json_fingerprint_is_the_sarif_line_hash(tmp_path: Path) -> None:
    (tmp_path / "s.py").write_text("a\nvulnerable()\n", encoding="utf-8")
    result = ScanResult(findings=[_finding("s.py", 2), _finding("s.py", None), _finding("gone.py", 4)])
    doc = json.loads(json_report.format_results(result, project_root=tmp_path))
    run = json.loads(sarif.format_results(result, project_root=tmp_path))["runs"][0]
    assert [f["fingerprint"] for f in doc["findings"]] == [
        r["partialFingerprints"]["primaryLocationLineHash"] for r in run["results"]
    ]
    assert doc["findings"][0]["fingerprint"] == hashlib.sha256(b"vulnerable()\0AAK-MCP-001").hexdigest()


def test_partial_fingerprint_from_line_is_the_two_formulas() -> None:
    finding = _finding("p.json", 7)
    assert partial_fingerprint_from_line(finding, "text") == hashlib.sha256(b"text\0AAK-MCP-001").hexdigest()
    assert partial_fingerprint_from_line(finding, None) == hashlib.sha256(b"AAK-MCP-001:p.json:7").hexdigest()


def test_sarif_keeps_its_old_private_names() -> None:
    """Code and tests import these from output/sarif.py; they now point at the
    shared modules."""
    from agent_audit_kit.rules import links

    assert sarif._build_fingerprint is full_fingerprint
    assert sarif._build_partial_fingerprint is partial_fingerprint_from_line
    assert sarif._help_uri is links.help_uri
    assert sarif._HELP_URI_BASE == links.HELP_URI_BASE
    assert fingerprints.FINGERPRINT_MAX_BYTES == 2_000_000


def test_sarif_read_finding_line_alias_matches_the_old_reader(tmp_path: Path) -> None:
    (tmp_path / "c.txt").write_bytes(CRAFTED["mixed.txt"])
    for line in _line_numbers(CRAFTED["mixed.txt"]):
        finding = _finding("c.txt", line)
        assert sarif._read_finding_line(finding, tmp_path) == _old_read_finding_line(finding, tmp_path)
