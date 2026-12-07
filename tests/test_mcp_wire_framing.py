"""`mcp_wire.framing`: stdio's newline frames, cut anywhere, capped per line, linear."""

from __future__ import annotations

import io
import json
import gc
import time

import pytest

from agent_audit_kit.mcp_wire.framing import MAX_LINE_BYTES, Line, LineSplitter, frame, write_message


def _lines(chunks: list[bytes], cap: int = MAX_LINE_BYTES) -> list[Line]:
    splitter = LineSplitter(cap)
    out: list[Line] = []
    for chunk in chunks:
        out.extend(splitter.feed(chunk))
    tail = splitter.close()
    return out + ([tail] if tail is not None else [])


def test_pieces_cut_anywhere_give_the_same_lines() -> None:
    data = b'{"a":1}\n{"b":"\xc3\xa9"}\r\n\n{"c":3}'
    whole = _lines([data])
    for step in (1, 2, 3, 7):
        assert _lines([data[i:i + step] for i in range(0, len(data), step)]) == whole
    assert [line.data for line in whole] == [b'{"a":1}', b'{"b":"\xc3\xa9"}', b"", b'{"c":3}']


def test_a_line_over_the_cap_is_reported_without_its_data_and_the_next_line_is_kept() -> None:
    out = _lines([b"x" * 30, b"y" * 30, b"\nok\n"], cap=50)
    assert out[0] == Line(b"", 60, oversized=True)
    assert out[1] == Line(b"ok", 2)


def test_a_line_over_the_cap_is_dropped_as_it_arrives() -> None:
    splitter = LineSplitter(64)
    for _ in range(100):
        assert splitter.feed(b"q" * 50) == []
    assert len(splitter._pending) == 0
    (line,) = splitter.feed(b"\n")
    assert line.oversized and line.size == 5000


def test_frame_is_one_line_however_many_newlines_the_strings_hold() -> None:
    message = {"jsonrpc": "2.0", "method": "tools/list", "params": {"note": "a\nb\r\nc"}}
    data = frame(message)
    assert data.count(b"\n") == 1 and data.endswith(b"\n")
    assert json.loads(data) == message
    stream = io.BytesIO()
    assert write_message(stream, message) == len(data) and stream.getvalue() == data


def _cpu_seconds(data: bytes, step: int, cap: int = MAX_LINE_BYTES) -> tuple[float, list[Line]]:
    """CPU seconds to split `data` fed `step` bytes at a time, with the cyclic collector
    paused: the result list keeps every Line alive, so its full passes grow faster than
    the input and turned a linear splitter's 4x into 9.4x on a CI runner (Python 3.11)."""
    splitter = LineSplitter(cap)
    out: list[Line] = []
    gc.collect()
    gc.disable()
    try:
        start = time.process_time()
        for i in range(0, len(data), step):
            out.extend(splitter.feed(data[i:i + step]))
        return time.process_time() - start, out
    finally:
        gc.enable()


@pytest.mark.parametrize("extra", [0, 1], ids=["at-the-cap", "past-the-cap"])
def test_one_long_line_fed_in_small_pieces_is_linear(extra: int) -> None:
    """A 4 MiB line dribbled 64 bytes at a time; a splitter that re-copied its
    pending line on every piece would take seconds."""
    seconds, out = _cpu_seconds(b"z" * (MAX_LINE_BYTES + extra) + b"\n", 64)
    assert len(out) == 1 and out[0].oversized == bool(extra)
    assert seconds < 2.0, f"{seconds:.2f} s of CPU"


def test_many_short_lines_split_in_linear_time() -> None:
    """Judged by growth, not a wall: four times the lines must cost well under
    sixteen times the CPU (quadratic), whatever the machine."""
    n = 400_000
    small, small_out = _cpu_seconds(b"{}\n" * (n // 4), 65536)
    big, big_out = _cpu_seconds(b"{}\n" * n, 65536)
    assert len(small_out) == n // 4 and len(big_out) == n
    ratio = big / max(small, 1e-3)
    assert ratio < 8.0, f"4x the lines cost {ratio:.1f}x the CPU ({small:.2f} s, {big:.2f} s)"
