"""Tests for the India PII scanner (AAK-INDIA-PII-001..006)."""

from __future__ import annotations

import random
import shutil
import uuid
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands._config_keys import SCAN_FORMATS
from agent_audit_kit.scanners import india_pii

FIX = Path(__file__).parent / "fixtures" / "cves" / "india_pii"


def test_verhoeff_validates_known_valid() -> None:
    # 234567897432 — constructed to pass Verhoeff
    assert india_pii._verhoeff_check("234567897432")


def test_verhoeff_rejects_invalid() -> None:
    assert not india_pii._verhoeff_check("234567897437")
    assert not india_pii._verhoeff_check("234567897431")  # off-by-one on last digit


def test_vulnerable_fires_all_six_rules(tmp_path: Path) -> None:
    shutil.copy(FIX / "vulnerable.txt", tmp_path / "data.txt")
    findings, _ = india_pii.scan(tmp_path)
    ids = {f.rule_id for f in findings}
    expected = {f"AAK-INDIA-PII-00{i}" for i in range(1, 7)}
    missing = expected - ids
    assert not missing, f"missing: {missing}, got {ids}"


def test_safe_fires_nothing(tmp_path: Path) -> None:
    shutil.copy(FIX / "safe.txt", tmp_path / "data.txt")
    findings, _ = india_pii.scan(tmp_path)
    assert findings == []


def test_aadhaar_masked_in_evidence(tmp_path: Path) -> None:
    (tmp_path / "d.txt").write_text("aadhaar: 234567897432")
    findings, _ = india_pii.scan(tmp_path)
    aadhaar = next(f for f in findings if f.rule_id == "AAK-INDIA-PII-001")
    assert aadhaar.evidence == "Aadhaar number (Verhoeff-valid): XXXXXXXX7432"


@pytest.mark.parametrize("fmt", SCAN_FORMATS)
def test_no_report_shows_the_first_digits_of_an_aadhaar_number(tmp_path: Path, fmt: str) -> None:
    """The first four with the last four and the checksum left 1,000 numbers to try."""
    groups = ["8765", "9431", "2468"]  # apart, so a scan of this file does not report the number
    (tmp_path / "d.txt").write_text(f"aadhaar: {' '.join(groups)}\naadhaar {''.join(groups)}\n", encoding="utf-8")
    out = tmp_path / "report"
    run = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", fmt, "-o", str(out), "--fail-on", "none"])
    assert run.exit_code == 0, run.output
    text = out.read_text(encoding="utf-8")
    assert "AAK-INDIA-PII-001" in text
    for shown in ("8765****", "87659431", "8765 9431", "9431 2468", "94312468"):
        assert shown not in text


@pytest.mark.parametrize(("handle", "shown"), [("ab", "a***"), ("abc", "a***"), ("abcd", "ab***"),
                                                ("ramesh.k", "ram***")])
def test_a_short_upi_handle_is_not_shown_whole(tmp_path: Path, handle: str, shown: str) -> None:
    (tmp_path / "d.txt").write_text(f"pay {handle}@upi\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [f.evidence for f in findings] == [f"UPI ID detected: {shown}@upi"]


def test_pan_masked_in_evidence(tmp_path: Path) -> None:
    (tmp_path / "d.txt").write_text("pan: ABCDE1234F")
    findings, _ = india_pii.scan(tmp_path)
    pan = next(f for f in findings if f.rule_id == "AAK-INDIA-PII-002")
    assert "ABCDE1234F" not in pan.evidence
    assert "ABC****F" in pan.evidence


def test_verhoeff_false_aadhaar_not_flagged(tmp_path: Path) -> None:
    # 12 digits starting 2-9 but NOT passing Verhoeff — should not fire 001
    (tmp_path / "d.txt").write_text("aadhaar: 234567897437")
    findings, _ = india_pii.scan(tmp_path)
    assert not any(f.rule_id == "AAK-INDIA-PII-001" for f in findings)


def test_bare_12_digit_id_without_context_not_flagged(tmp_path: Path) -> None:
    """FP guard: a bare 12-digit numeric id that coincidentally passes the
    Verhoeff checksum, with no Aadhaar/UID cue nearby, must not fire 001."""
    n = next(c for c in range(200000000000, 200000000300) if india_pii._verhoeff_check(str(c)))
    (tmp_path / "config.py").write_text(f"REQUEST_ID = {n}\nMAX_ROWS = {n}\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert not any(f.rule_id == "AAK-INDIA-PII-001" for f in findings), (
        f"bare verhoeff-valid id {n} without aadhaar context must not fire"
    )


def test_bare_12_digit_with_aadhaar_context_fires(tmp_path: Path) -> None:
    """The same bare number labeled `aadhaar` must fire."""
    n = next(c for c in range(200000000000, 200000000300) if india_pii._verhoeff_check(str(c)))
    (tmp_path / "d.py").write_text(f"aadhaar_number = {n}\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert any(f.rule_id == "AAK-INDIA-PII-001" for f in findings)


# ---------------------------------------------------------------------------
# Env and config files are read
#
# `_iter_source` tested `path.suffix` against the extension list, and
# `Path(".env").suffix` is empty, so a file named `.env` was never opened, nor
# `.env.local` (suffix `.local`). `.cfg`, `.ini` and `.conf` were off the list too.
# The same text in `deploy/prod.env` (suffix `.env`) fired.
# ---------------------------------------------------------------------------

_PII = "CUSTOMER_PAN=ABCDE1234F\nSUPPORT_PHONE=+919876543210\n"


@pytest.mark.parametrize(
    "name", [".env", ".env.local", ".env.production", "deploy/prod.env", "app.cfg", "settings.ini", "nginx.conf"]
)
def test_env_and_config_files_are_read(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_PII, encoding="utf-8")

    findings, scanned = india_pii.scan(tmp_path)

    assert {(f.rule_id, f.file_path, f.line_number) for f in findings} == {
        ("AAK-INDIA-PII-002", name, 1),
        ("AAK-INDIA-PII-005", name, 2),
    }
    assert name in scanned


def test_an_export_is_still_not_read(tmp_path: Path) -> None:
    (tmp_path / "customers.csv").write_text(_PII, encoding="utf-8")

    findings, scanned = india_pii.scan(tmp_path)

    assert findings == [] and scanned == set()


# ---------------------------------------------------------------------------
# A UUID, or a row of numbers, is not an Aadhaar number
#
# On 16 vendor MCP server repos, 0.7.16 reported 26 CRITICAL AAK-INDIA-PII-001
# findings and every one was wrong: 25 were UUIDs whose groups read as a grouped
# Aadhaar number, and one was three fields of a `/proc/<pid>/stat` test string.
# ---------------------------------------------------------------------------

# Verhoeff-valid, so each shape below would fire if it were read as an Aadhaar number.
_GROUPS = "2345-6789-0124"


@pytest.mark.parametrize(
    "line",
    [
        # The middle groups, as a grouped number: `2222-3333-4444`.
        'servicePrincipalId: "11111111-2222-3333-4444-555555555555"',
        # The first two groups, as one with a single hyphen: `33333333-3333`.
        'const TS = "33333333-3333-4333-8333-333333333333";',
        # Hex letters on both sides, so only the UUID's own shape tells it apart.
        f'id = "abcdefab-{_GROUPS}-abcdefabcdef"',
        f'id = "ABCDEFAB-{_GROUPS}-ABCDEFABCDEF"',
        f'id = "{{abcdefab-{_GROUPS}-abcdefabcdef}}"',
        f"urn:uuid:abcdefab-{_GROUPS}-abcdefabcdef",
        # A prefix joined by a hyphen leaves the UUID as it is.
        'KEY = "ctx-11111111-2222-3333-4444-555555555555"',
        # The last group as a bare run, beside a `uid` cue.
        'uid = "abcdefab-abcd-abcd-abcd-234567890124"',
        # A UUID in prose.
        "Use service principal 11111111-2222-3333-4444-555555555555 and stream s1.",
    ],
)
def test_a_uuid_is_not_read_as_an_aadhaar_number(tmp_path: Path, line: str) -> None:
    (tmp_path / "ids.test.ts").write_text(line + "\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [f for f in findings if f.rule_id == "AAK-INDIA-PII-001"] == []


@pytest.mark.parametrize(
    "line",
    [
        # Fields of a `/proc/<pid>/stat` line: the run is followed by another field.
        'isForeground("9 (cat) S 2345 6789 0124 0 -1 0")',
        # The same three groups with a number before them.
        'row = "7 2345 6789 0124"',
        f'row = "7-{_GROUPS}"',
        f'row = "{_GROUPS}-5"',
    ],
)
def test_a_row_of_numbers_is_not_read_as_an_aadhaar_number(tmp_path: Path, line: str) -> None:
    (tmp_path / "stat.test.ts").write_text(line + "\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [f for f in findings if f.rule_id == "AAK-INDIA-PII-001"] == []


@pytest.mark.parametrize(
    "text",
    [
        "aadhaar: 2345 6789 0124\n",
        f'"aadhaar": "{_GROUPS}"\n',
        "aadhaar_number = 234567890124\n",
        "name,aadhaar\nFixture Person,2345 6789 0124\n",
        "Aadhaar 2345 6789 0124 - verified\n",
        # A UUID on the same line, or the line before, does not hide it.
        "id 11111111-2222-3333-4444-555555555555 aadhaar 2345 6789 0124\n",
        "request = '11111111-2222-3333-4444-555555555555'\naadhaar = '2345 6789 0124'\n",
        # A number with no space or hyphen between it and the run does not join it.
        "aadhaar 1, 2345 6789 0124, 7\n",
        # Hex groups that make no UUID (a first group of nine, a last of thirteen)
        # skip nothing.
        f"ref abcdefabc-{_GROUPS}-abcdefabcdef aadhaar\n",
        f"ref abcdefab-{_GROUPS}-abcdefabcdef0 aadhaar\n",
        # A bare run is one number, not three, so a number beside it changes nothing.
        "aadhaar 234567890124 7\n",
    ],
)
def test_an_aadhaar_number_still_fires(tmp_path: Path, text: str) -> None:
    (tmp_path / "kyc.txt").write_text(text, encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [f.evidence for f in findings if f.rule_id == "AAK-INDIA-PII-001"] == [
        "Aadhaar number (Verhoeff-valid): XXXXXXXX0124"
    ]


def test_no_india_pii_rule_reads_a_uuid(tmp_path: Path) -> None:
    """None of the six patterns reads a UUID, in either case, braced or as a URN.

    The digit-heavy half makes Aadhaar-shaped groups common: before the UUID skip,
    these 2,000 UUIDs gave 16 AAK-INDIA-PII-001 findings. No other rule's pattern can match
    inside one (PAN, IFSC and the vehicle code need letters and digits in lengths no
    UUID group has, UPI an `@` and the phone `+91`), and none does.
    """
    rng = random.Random(5)
    lines = []
    for i in range(2_000):
        if i % 2:
            text = str(uuid.UUID(int=rng.getrandbits(128)))
        else:
            hexes = "".join(rng.choice("0123456789" * 6 + "abcdefABCDEF") for _ in range(32))
            text = f"{hexes[:8]}-{hexes[8:12]}-{hexes[12:16]}-{hexes[16:20]}-{hexes[20:]}"
        text = (text, text.upper(), "{" + text + "}", "urn:uuid:" + text)[i % 4]
        lines.append(("uid " if i % 3 == 0 else "") + text + "\n")
    (tmp_path / "ids.txt").write_text("".join(lines), encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert findings == []


def test_the_uuid_spans_answer_as_a_search_of_every_span_would() -> None:
    rng = random.Random(3)
    for _ in range(300):
        text = "".join(rng.choice(["abcdefab-2345-6789-0124-abcdefabcdef", "x", " ", "-", "2345"])
                       for _ in range(rng.randint(0, 12)))
        spans = india_pii._Spans(india_pii._UUID_RE, text)
        every = [m.span() for m in india_pii._UUID_RE.finditer(text)]
        for start in range(len(text) + 1):
            for end in range(start + 1, min(len(text), start + 40) + 1):
                assert spans.overlap(start, end) == any(s < end and e > start for s, e in every), (text, start, end)
# Each finding on the line of its own match
#
# The rules report one finding per match. Each finding was placed by searching the
# file for its matched text, so every match of the same text was reported at the
# line of the first, and a match whose text first appears inside a longer word was
# reported at that word's line. On 16 vendor MCP server repos, 26 findings of 0.7.16
# sat on 14 lines; one file held the same value on five lines, all reported at the
# first.
# ---------------------------------------------------------------------------

_REPEATED = [
    ("AAK-INDIA-PII-001", "aadhaar 2345 6789 0124"),
    ("AAK-INDIA-PII-002", "pan ABCDE1234F"),
    ("AAK-INDIA-PII-003", "upi ab@ybl"),
    ("AAK-INDIA-PII-004", "ifsc ABCD0123456"),
    ("AAK-INDIA-PII-005", "phone +919876543210"),
    ("AAK-INDIA-PII-006", "car MH 12 AB 1234"),
]


@pytest.mark.parametrize("rule_id, line", _REPEATED)
def test_the_same_value_on_three_lines_is_reported_on_each(tmp_path: Path, rule_id: str, line: str) -> None:
    (tmp_path / "data.txt").write_text(f"{line}\n\n{line}\nother\n{line}\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [(f.rule_id, f.line_number) for f in findings] == [(rule_id, 1), (rule_id, 3), (rule_id, 5)]


def test_every_rule_reports_each_of_its_matches_at_its_line(tmp_path: Path) -> None:
    lines = [line for _rule, line in _REPEATED] * 2
    # Bytes, so Windows' text mode does not turn each `\r\n` into `\r\r\n`.
    (tmp_path / "data.txt").write_bytes(("\r\n".join(lines) + "\r\n").encode())
    findings, _ = india_pii.scan(tmp_path)
    assert sorted((f.rule_id, f.line_number) for f in findings) == sorted(
        (rule, i + 1 + offset) for i, (rule, _line) in enumerate(_REPEATED) for offset in (0, len(_REPEATED))
    )


def test_a_match_is_placed_by_its_offset_not_by_its_text(tmp_path: Path) -> None:
    # Line 1 holds the digits inside a longer word, which is not a match; a search
    # for the matched text found them there first.
    (tmp_path / "kyc.md").write_text("ref x2345 6789 0124\naadhaar 2345 6789 0124\n", encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert [(f.rule_id, f.line_number) for f in findings] == [("AAK-INDIA-PII-001", 2)]


@pytest.mark.parametrize(
    ("text", "fires"),
    [
        ("aadhaar" + "." * 57 + "234567890124\n", True),  # the cue starts 64 characters before
        ("aadhaar" + "." * 58 + "234567890124\n", False),  # 65
        ("234567890124" + "." * 17 + "aadhaar\n", True),  # it ends 24 characters after
        ("234567890124" + "." * 18 + "aadhaar\n", False),  # 25
    ],
)
def test_a_bare_run_needs_its_cue_within_64_characters_before_or_24_after(
    tmp_path: Path, text: str, fires: bool
) -> None:
    """The window the limitation states, at its edges."""
    (tmp_path / "kyc.txt").write_text(text, encoding="utf-8")
    findings, _ = india_pii.scan(tmp_path)
    assert bool([f for f in findings if f.rule_id == "AAK-INDIA-PII-001"]) is fires
