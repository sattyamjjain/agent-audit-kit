"""Every release a bundled advisory lists, a version pin naming its package reports.

On 0.6.29 the langflow pin stopped at 1.12.0 while IBM's records of 29 Oct named
Langflow OSS 1.0.0 through 1.12.8 (CVE-2026-110186, CVSS 9.8), and nothing
failed: the advisory feed knew nothing of them, and no test compared a pin's
floor with what an advisory says. This test reads every OSV and NVD entry in the
0.6.39 bundle (frozen in tests/fixtures/feeds) against the `_Pin` rows naming its package, on
release triples as `_fires` reads a version, and fails when the advisory lists a
release at or above a row's floor that no row reports, unless the rule of a row
naming the package names the CVE: a disposition someone wrote down. It failed
on the tree that first bundled IBM's entries, while the langflow floor was still
1.12.0. Offline: the feed is that frozen file, never the shipped or cached one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.malicious_feed import canonical_name
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._versions import (
    TOP,
    ZERO,
    Spans,
    intersect,
    interval_spans,
    parse_version,
    subtract,
    union,
)
from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _PINS, _fires, _Pin

_REGISTRY = {"py": "PyPI", "js": "npm"}


#: The 0.6.39 bundle the test was written against, named here rather than read from
#: `advisory_feed.BUNDLED_FEED`: the parametrize below runs at collection, before
#: conftest's `_frozen_advisory_bundle` points that at this file, and from 0.6.40 the
#: shipped file is rebuilt at each release with every advisory for 443 agent-lane
#: packages, most of them flaws no single-CVE pin row was written to report.
FROZEN_BUNDLE = Path(__file__).resolve().parent / "fixtures" / "feeds" / "advisories-frozen.json"


def _bundled() -> Iterator[advisory_feed.Advisory]:
    path = FROZEN_BUNDLE
    feed = advisory_feed.parse_feed(json.loads(path.read_text(encoding="utf-8")), "bundled", path)
    for ecosystem in ("PyPI", "npm"):
        for name in sorted(feed.names(ecosystem)):
            yield from feed.advisories(ecosystem, name)


def _pins(ecosystem: str, name: str) -> list[_Pin]:
    key = canonical_name(ecosystem, name)
    return [pin for pin in _PINS
            if (pin.ecosystem is None or _REGISTRY.get(pin.ecosystem) == ecosystem)
            and any(canonical_name(ecosystem, n) == key for n in pin.names)]


def _reported(pins: list[_Pin]) -> Spans:
    """The releases the rows report, as `_fires` decides for a stated version."""
    pieces = []
    for pin in pins:
        low, high = pin.introduced or ZERO, TOP if pin.floor is None else pin.floor
        if low < high:
            pieces.append((low, high))
        pieces.extend(pin.also)
    return union(pieces)


def _unreported(advisory: advisory_feed.Advisory, pins: list[_Pin]) -> Spans:
    """What the advisory lists at or above a row's floor that no row reports."""
    floors = [pin.floor for pin in pins if pin.floor is not None]
    if not floors:
        return ()
    affected = interval_spans(((r.introduced, r.fixed, r.last_affected) for r in advisory.ranges),
                              advisory.versions)
    return intersect(subtract(affected, _reported(pins)), ((min(floors), TOP),))


def _pinned_advisories() -> list[tuple[advisory_feed.Advisory, list[_Pin]]]:
    return [(advisory, pins) for advisory in _bundled() if (pins := _pins(advisory.ecosystem, advisory.name))]


def test_the_bundled_feed_holds_advisories_a_pin_names() -> None:
    """Not vacuous: IBM's three langflow entries are pinned packages."""
    named = {(a.name, a.id) for a, _ in _pinned_advisories()}
    assert {("langflow", "CVE-2026-110186"), ("langflow", "CVE-2026-93680"),
            ("langflow", "CVE-2026-104339")} <= named


@pytest.mark.parametrize(("advisory", "pins"), _pinned_advisories(), ids=lambda v: getattr(v, "id", ""))
def test_a_pin_reports_every_release_a_bundled_advisory_lists(advisory: advisory_feed.Advisory,
                                                             pins: list[_Pin]) -> None:
    unreported = _unreported(advisory, pins)
    if not unreported:
        for row in advisory.ranges:  # the highest affected release, where the advisory names it
            last = parse_version(row.last_affected) if row.last_affected is not None else None
            if last is not None:
                assert any(_fires(pin, last) for pin in pins), (advisory.id, row.last_affected)
        return
    disposed = [pin.rule_id for pin in pins if any(cve in RULES[pin.rule_id].description for cve in advisory.cves)]
    floors = sorted({".".join(map(str, pin.floor)) for pin in pins if pin.floor is not None})
    assert disposed, (
        f"{advisory.label()} lists {advisory.ecosystem} `{advisory.name}` releases from "
        f"{'.'.join(map(str, unreported[0][0]))} that no pin reports (floors {', '.join(floors)}; "
        f"rules {', '.join(sorted({pin.rule_id for pin in pins}))}). Raise the floor to the release the "
        "vendor names as fixed, or name the CVE in the rule's description with the reason it stays."
    )


def test_the_langflow_floor_covers_ibm_s_records() -> None:
    """The case that made this test: through 1.12.8 is reported, 1.13.0 is not. Since
    2026-12-03 three more rows read `langflow` (IBM's bulletin 7297616, fixed in 1.13.1),
    since 2026-12-04 three more from the same bulletin (#1310, #1311, #1314), since
    2026-12-05 six more (#1319 to #1324), since 2026-12-06 one more (#1341), and since
    2026-12-07 three more, for thirteen of the sixteen records the watcher held (the other
    three joined rows already here). Since 2026-12-18 four more, one per fix release of IBM's
    December bulletins (1.13.2 to 1.13.5), each from 1.0.0."""
    pins = _pins("PyPI", "langflow")
    (pin,) = [p for p in pins if p.rule_id == "AAK-MCP-LANGFLOW-CVE-2026-12940-001"]
    assert _fires(pin, (1, 12, 8)) and not _fires(pin, (1, 13, 0))
    december = {(1, 13, 2): "AAK-LANGFLOW-CVE-2026-128863-001", (1, 13, 3): "AAK-LANGFLOW-CVE-2026-134532-001",
                (1, 13, 4): "AAK-LANGFLOW-CVE-2026-136205-001", (1, 13, 5): "AAK-LANGFLOW-CVE-2026-141292-001"}
    later = [p for p in pins if p is not pin and p.rule_id not in december.values()]
    assert len(later) == 16 and all(_fires(p, (1, 13, 0)) and not _fires(p, (1, 13, 1)) for p in later)
    rows = {p.floor: p for p in pins if p.rule_id in december.values()}
    assert {floor: p.rule_id for floor, p in rows.items()} == december
    for floor, p in rows.items():
        last = (*floor[:2], floor[2] - 1)
        assert _fires(p, (1, 0, 0)) and _fires(p, last) and not _fires(p, floor), p.rule_id
        assert not _fires(p, (0, 6, 12)), p.rule_id
