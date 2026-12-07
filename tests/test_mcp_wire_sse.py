"""`mcp_wire.sse.SseParser`: the WHATWG event-stream rules, pieces cut anywhere,
the per-event cap, and linear time on hostile streams."""

from __future__ import annotations

import gc
import time

import pytest

from agent_audit_kit.mcp_wire.sse import MAX_EVENT_BYTES, SseEvent, SseParser


def _all(data: bytes, step: int | None = None, cap: int = MAX_EVENT_BYTES) -> list[SseEvent]:
    parser = SseParser(cap)
    if step is None:
        return parser.feed(data)
    events: list[SseEvent] = []
    for i in range(0, len(data), step):
        events.extend(parser.feed(data[i:i + step]))
    return events


@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
def test_every_line_ending(ending: bytes) -> None:
    data = ending.join([b"event: note", b"id: 7", b"data: one", b"data: two", b"", b""])
    (event,) = _all(data)
    assert (event.event, event.id, event.data) == ("note", "7", "one\ntwo")


def test_pieces_cut_anywhere_give_the_same_events() -> None:
    data = ("\ufeffdata: caf\u00e9 \u2603\r\n\r\n: keep-alive\r\nid: a\r\ndata:x\r\n\r\n"
            "event: e\rdata: \u00e9\r\r").encode()
    whole = _all(data)
    assert [e.data for e in whole] == ["caf\u00e9 \u2603", "x", "\u00e9"]
    for step in (1, 2, 3, 5):
        assert _all(data, step) == whole


def test_a_crlf_split_between_two_feeds_is_one_line_end() -> None:
    parser = SseParser()
    assert parser.feed(b"data: a\r") == []
    assert parser.feed(b"\n") == []
    (event,) = parser.feed(b"\r\n")
    assert event.data == "a"


def test_field_rules() -> None:
    data = (b"data\n\n"            # no colon: field "data" with an empty value
            b"data:  two spaces\n\n"  # one leading space removed
            b"id: has\x00nul\nretry: 15x\ndata: x\n\n"  # NUL id and non-digit retry ignored
            b"retry: 2500\nunknown: y\ndata: y\n\n"
            b"id: only-an-id\n\n")  # no data: nothing dispatched, the id still sticks
    parser = SseParser()
    events = parser.feed(data)
    assert [e.data for e in events] == ["", " two spaces", "x", "y"]
    assert events[2].id is None and events[2].retry is None
    assert events[3].retry == 2500
    assert parser.last_event_id == "only-an-id"


def test_an_unfinished_event_is_dropped_at_close() -> None:
    parser = SseParser()
    assert parser.feed(b"data: done\n\ndata: half") == [SseEvent(data="done", size=11)]
    assert parser.close() == len(b"data: half")


def test_an_event_over_the_cap_is_reported_without_its_data() -> None:
    data = b"data: small\n\n" + b"data: " + b"z" * 100 + b"\n" + b"data: more\n\n" + b"data: after\n\n"
    events = _all(data, cap=64)
    assert [(e.data, e.oversized) for e in events] == [("small", False), ("", True), ("after", False)]
    assert events[1].size > 64


def test_a_line_over_the_cap_is_dropped_as_it_arrives() -> None:
    parser = SseParser(64)
    for _ in range(100):
        assert parser.feed(b"q" * 50) == []
    assert len(parser._pending) == 0  # nothing of it is kept
    (event,) = parser.feed(b"\n\n")
    assert event.oversized and event.size == 5001


def _cpu_seconds(data: bytes, step: int) -> tuple[float, list[SseEvent]]:
    """CPU seconds to parse `data` fed `step` bytes at a time, with the cyclic collector
    paused: the event list keeps every event alive, so its full passes grow faster than
    the input and turned a linear parser's 4x into 8.5x on a CI runner (Python 3.11)."""
    parser = SseParser()
    events: list[SseEvent] = []
    gc.collect()
    gc.disable()
    try:
        start = time.process_time()
        for i in range(0, len(data), step):
            events.extend(parser.feed(data[i:i + step]))
        return time.process_time() - start, events
    finally:
        gc.enable()


def test_many_small_events_parse_in_linear_time() -> None:
    """4 MiB of one-byte events, in 64 KiB pieces as the proxy reads them.

    Judged by how the cost grows, not by a fixed CPU bound: the full input took
    0.45 s on a loaded laptop and 2.01 s on a CI runner (2026-12-06), so a 2 s
    wall failed on runner speed alone. Four times the events costs about four
    times as much when parsing is linear and about sixteen times when it is
    quadratic, so a ratio under 8 separates the two on any machine. The 20 s
    ceiling only catches a parser that has become pathologically slow.
    """
    n = MAX_EVENT_BYTES // 9
    small_seconds, small_events = _cpu_seconds(b"data: x\n\n" * (n // 4), 65536)
    seconds, events = _cpu_seconds(b"data: x\n\n" * n, 65536)
    assert len(small_events) == n // 4 and len(events) == n
    ratio = seconds / max(small_seconds, 1e-3)
    assert ratio < 8.0, f"4x the events cost {ratio:.1f}x the CPU ({small_seconds:.2f} s, {seconds:.2f} s)"
    assert seconds < 20.0, f"{seconds:.2f} s of CPU for {len(events)} events"


@pytest.mark.parametrize("extra", [0, 1], ids=["at-the-cap", "past-the-cap"])
def test_one_long_line_fed_in_small_pieces_is_linear(extra: int) -> None:
    """A 4 MiB line dribbled 64 bytes at a time: 0.02 s here; a parser that
    re-copies its pending line on every piece took 9.2 s."""
    line = b"data: " + b"y" * (MAX_EVENT_BYTES - 7 + extra)
    seconds, events = _cpu_seconds(line + b"\n\n", 64)
    assert len(events) == 1 and events[0].oversized == bool(extra)
    assert seconds < 2.0, f"{seconds:.2f} s of CPU"
