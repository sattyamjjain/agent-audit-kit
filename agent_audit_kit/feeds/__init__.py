"""`aak watch-cve` CVE-feed poller.

Polls the NVD 2.0 API for CVEs matching a keyword (`AAK_NVD_KEYWORD`, default
`mcp`) and writes each one it has not seen before to stdout, one JSON object per
line, for an operator to pipe into whatever notifier they run.

**Status: [experimental], one feed: `nvd`.** Its network call is opt-in behind
`--online`, so a default run (and CI) reads its on-disk cache and never touches
the network. Earlier releases also listed `ox`, `cert-cc`, `thaicert` and
`ironplate`, which had no fetcher and only reported that, and an `--emit` option
naming Slack, webhook and GitHub sinks that printed the payload to stderr
instead of sending it. Both are gone: an unknown feed id, those four included,
and any `emit` value make `run_watch` return 2 with a message that says what to
use instead, before anything is fetched. A fetcher is registered by setting
`FEED_REGISTRY[<id>]`; tests inject one that way.

`run_watch(feed_ids, interval_seconds, max_iterations, dry_run)` is the entry
point. Each iteration over the requested feeds:

    1. Fetch the feed.
    2. Diff against the local "seen" set in `watch-state.json` in `AAK_HOME`
       (`~/.agent-audit-kit/` by default).
    3. Print every new entry as one line of JSON, and record it as seen unless
       this is a dry run.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit.paths import aak_home


def _state_file() -> Path:
    """`watch-state.json` in `paths.aak_home()`, read at call time (it was worked
    out from AAK_HOME when this module was imported, through 0.6.39)."""
    return aak_home() / "watch-state.json"


def _load_state() -> dict[str, Any]:
    state_file = _state_file()
    if not state_file.is_file():
        return {"seen": []}
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"seen": []}


def _save_state(state: dict[str, Any]) -> None:
    state_file = _state_file()
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


# --- NVD 2.0 feed ------------------------------------------------------------
#
# NVD 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0) has a public rate
# limit of 5 requests / rolling 30 s (50 with an API key in NVD_API_KEY). A poll
# makes ONE request (a single results page), so it stays well under the limit.
# The network call is gated by `_ONLINE`, set only by run_watch(online=True) from
# the CLI's explicit `--online` flag — so a default run, and CI, never touch the
# network: the feed reads its on-disk cache instead.

_NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_KEYWORD = os.environ.get("AAK_NVD_KEYWORD", "mcp")
_NVD_RESULTS = 50

# Gates the ONLY network call in this module. Off by default so nothing polls the
# network without the explicit opt-in.
_ONLINE = False


def _nvd_cache_path() -> Path:
    """`AAK_NVD_CACHE`, else `nvd-cache.json` in `paths.aak_home()`."""
    named = os.environ.get("AAK_NVD_CACHE")
    return Path(named) if named else aak_home() / "nvd-cache.json"


def _parse_nvd(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse an NVD 2.0 /cves response body into watch entries. Pure and offline."""
    out: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []) or []:
        cve = (item or {}).get("cve", {}) or {}
        cid = cve.get("id")
        if not cid:
            continue
        descs = cve.get("descriptions", []) or []
        title = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        out.append({
            "cve_id": cid,
            "title": title.strip()[:240],
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "published": cve.get("published", ""),
        })
    return out


def _read_nvd_cache() -> list[dict[str, Any]]:
    path = _nvd_cache_path()
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data.get("entries", []) if isinstance(data, dict) else []


def _fetch_nvd_online() -> list[dict[str, Any]]:
    import urllib.parse
    import urllib.request

    params = urllib.parse.urlencode(
        {"keywordSearch": _NVD_KEYWORD, "resultsPerPage": _NVD_RESULTS}
    )
    headers = {"User-Agent": "agent-audit-kit-watch-cve"}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(f"{_NVD_ENDPOINT}?{params}", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — fixed https host
        payload = json.loads(resp.read().decode("utf-8"))
    entries = _parse_nvd(payload)
    path = _nvd_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"keyword": _NVD_KEYWORD, "entries": entries}, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return entries


def _nvd_fetcher(feed_id: str) -> list[dict[str, Any]]:
    """The NVD 2.0 feed. Reads the disk cache; only reaches the network when
    run_watch was called with online=True (the CLI's `--online` flag)."""
    if _ONLINE:
        try:
            return _fetch_nvd_online()
        except Exception as exc:  # noqa: BLE001 — degrade to cache on any network error
            sys.stderr.write(f"[aak watch-cve] nvd fetch failed ({exc}); using cache\n")
    return _read_nvd_cache()


FEED_REGISTRY: dict[str, Callable[[str], list[dict[str, Any]]]] = {
    "nvd": _nvd_fetcher,      # NVD 2.0 API (network only with --online)
}

# Feed ids earlier releases listed with no fetcher behind them. Named only so the
# error for one of them says why it went, rather than reading like a typo.
_REMOVED_FEEDS = ("ox", "cert-cc", "thaicert", "ironplate")

EMIT_REMOVED = (
    "--emit was never implemented and is removed; watch-cve writes one JSON object "
    "per new CVE to stdout, so pipe it to your notifier."
)


def _unknown_feed_message(feed_id: str) -> str:
    available = ", ".join(sorted(FEED_REGISTRY))
    why = (
        f" ({feed_id} was listed by earlier releases but never had a fetcher)"
        if feed_id in _REMOVED_FEEDS else ""
    )
    return f"unknown feed {feed_id!r}{why}; available: {available}"


def _print_entry(payload: dict[str, Any]) -> None:
    """One JSON object per line, so a notifier can read stdout line by line."""
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def run_watch(
    *,
    feed_ids: list[str],
    interval_seconds: int,
    max_iterations: int,
    dry_run: bool,
    online: bool = False,
    emit: str | None = None,
) -> int:
    """Run the watch loop over the requested feeds.

    Returns 2, having fetched nothing, when ``emit`` is set, when no feed is named,
    or when any feed id is not in `FEED_REGISTRY`: a run asked for something that
    does not exist would otherwise look like a clean poll that found nothing.
    Returns 0 once polling ends (after ``max_iterations``, or on Ctrl-C), even when
    a fetch failed: that failure is printed and the loop keeps going.

    ``online`` gates the one network call (the NVD feed): False by default, so a
    run without the CLI's `--online` flag never touches the network (the NVD feed
    reads its on-disk cache instead). ``dry_run`` prints new entries without
    recording them as seen, so the next run prints them again.
    """
    global _ONLINE
    _ONLINE = online

    if emit is not None:
        sys.stderr.write(f"[aak watch-cve] {EMIT_REMOVED}\n")
        return 2
    problems = [_unknown_feed_message(f) for f in feed_ids if f not in FEED_REGISTRY]
    if not feed_ids:
        problems.append(f"no feed requested; available: {', '.join(sorted(FEED_REGISTRY))}")
    if problems:
        for problem in problems:
            sys.stderr.write(f"[aak watch-cve] {problem}\n")
        sys.stderr.flush()
        return 2

    state = _load_state()
    seen: set[str] = set(state.get("seen", []) or [])
    iteration = 0
    try:
        while True:
            iteration += 1
            for feed_id in feed_ids:
                fetcher = FEED_REGISTRY[feed_id]
                try:
                    entries = fetcher(feed_id)
                except Exception as exc:  # noqa: BLE001 — keep daemon alive
                    sys.stderr.write(f"[aak watch-cve] {feed_id} fetch failed: {exc}\n")
                    continue
                for entry in entries:
                    cve = entry.get("cve_id") or entry.get("id")
                    if not cve or cve in seen:
                        continue
                    seen.add(cve)
                    _print_entry({
                        "feed": feed_id,
                        "cve": cve,
                        "title": entry.get("title", ""),
                        "url": entry.get("url", ""),
                        "covered": False,
                    })
            if not dry_run:
                state["seen"] = sorted(seen)
                _save_state(state)
            if max_iterations and iteration >= max_iterations:
                return 0
            time.sleep(max(1, interval_seconds))
    except KeyboardInterrupt:
        return 0


__all__ = ["EMIT_REMOVED", "FEED_REGISTRY", "run_watch"]
