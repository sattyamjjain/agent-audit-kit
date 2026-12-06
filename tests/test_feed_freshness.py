"""How old the malicious-release and advisory feeds are, said where a user looks.

On 2026-11-18 a scan of `agent-framework==1.26.2` (OSV MAL-2026-20101, published
that day) said "No findings.": no `aak update` had run, so it read the bundled
feed from 2026-11-12, and the only sign was a dim footer line. These tests pin
what a scan now says about an old feed: `ageDays` and `stale` in every report, a
line in the console footer and a notification in the SARIF run (from 0.6.40 a
NOTE for the copy bundled with the release and a WARNING for a cached or
unreadable one), `--max-feed-age` and `--fail-on-stale-feed`, the Action's
`update-feeds` input, and the bundled agent-framework entry. The clock is pinned
and nothing is fetched.
"""

from __future__ import annotations

import ast
import http.client
import json
import os
import shutil
import socket
import subprocess
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import __version__, advisory_feed, malicious_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.commands._common import EXIT_ERROR
from agent_audit_kit.engine import run_scan
from agent_audit_kit.output.console import format_results as console_results
from agent_audit_kit.output.json_report import format_results as json_results
from agent_audit_kit.output.notices import NO_AGENT_SURFACE_NOTICE_ID
from agent_audit_kit.output.sarif import format_results as sarif_results

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "malicious_releases"
RULE = "AAK-MALICIOUS-RELEASE-001"
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
WARNING = "WARNING: malicious-release feed"
NOTE = "NOTE: malicious-release feed"


def _stamp(days_old: float) -> str:
    return (NOW - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _feeds(malicious: str, advisories: str | None = None) -> None:
    """Cached copies of both feeds, generated at the given times (the advisory feed
    a day old unless given), so the bundled copies' real age plays no part."""
    path = malicious_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": malicious, "source": "test feed", "entries": [
        {"id": "MAL-TEST-1", "aliases": [], "ecosystem": "PyPI", "name": "aak-evil", "versions": ["1.0.0"],
         "modified": "", "url": ""}]}))
    advisory_feed.cache_path().write_text(json.dumps({
        "generated_at": advisories if advisories is not None else _stamp(1), "source": "test advisories",
        "entries": [], "nvd": [], "launch": []}))


SHIPPED_MAX_FEED_AGE_DAYS = 3


@pytest.fixture(autouse=True)
def _pinned_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clock at NOW, and the shipped default age back (conftest turns it off
    for every other test)."""
    monkeypatch.setattr(malicious_feed, "_utc_now", lambda: NOW)
    monkeypatch.setattr(malicious_feed, "DEFAULT_MAX_FEED_AGE_DAYS", SHIPPED_MAX_FEED_AGE_DAYS)


def test_the_shipped_default_is_three_days() -> None:
    """Read from the source, since conftest replaces the module's value in every test."""
    tree = ast.parse((REPO / "agent_audit_kit" / "malicious_feed.py").read_text(encoding="utf-8"))
    [value] = [node.value for node in tree.body if isinstance(node, ast.Assign)
               and [getattr(t, "id", None) for t in node.targets] == ["DEFAULT_MAX_FEED_AGE_DAYS"]]
    assert ast.literal_eval(value) == SHIPPED_MAX_FEED_AGE_DAYS
    assert "(default 3)" in " ".join(CliRunner().invoke(cli, ["scan", "--help"]).output.split())


def _scan(*args: str, path: Path = FIXTURES / "negative"):
    """`aak scan`, stdout and stderr together in `.output`."""
    return CliRunner().invoke(cli, ["scan", str(path), *args])


def _split_runner() -> CliRunner:
    """A runner whose results keep stderr apart from stdout on Click 8.1 (the
    Python 3.9 leg) and on 8.2, which always does and dropped the argument."""
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()


def _notifications(sarif: dict) -> list[dict]:
    """The run's stale-feed notifications. The fixture holds no agent surface, so its
    run also carries the no-agent-surface notice (tests/test_no_agent_surface_notice.py),
    which is not about the feeds."""
    return [n for n in sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            if n.get("descriptor", {}).get("id") != NO_AGENT_SURFACE_NOTICE_ID]


# ---- feed_staleness -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "generated, limit, age, stale",
    [
        (_stamp(1), 3, "1.0", "false"),
        (_stamp(3), 3, "3.0", "false"),          # exactly the limit is not past it
        (_stamp(3.05), 3, "3.0", "true"),        # past it, though it rounds to 3.0
        (_stamp(5), 3, "5.0", "true"),
        (_stamp(40), 0, "40.0", "false"),        # 0 turns the age test off
        (_stamp(-1), 3, "0.0", "false"),         # a time ahead of the clock is not old
        ("2026-11-19T12:00:00.123456789Z", 3, "1.0", "false"),  # OSV's nine fractional digits
        ("2026-11-19T12:00:00", 3, "1.0", "false"),             # no zone: UTC
        ("2026-11-19T17:30:00+05:30", 3, "1.0", "false"),
        ("", 3, "unknown", "true"),
        ("yesterday", 0, "unknown", "true"),    # unknown age is stale even with the test off
        ("9999-12-31T23:59:59-23:00", 3, "unknown", "true"),
    ],
)
def test_feed_staleness(generated: str, limit: int, age: str, stale: str) -> None:
    assert malicious_feed.feed_staleness({"generatedAt": generated}, limit, now=NOW) == {"ageDays": age, "stale": stale}


def test_a_bundled_copy_checked_since_it_was_generated_is_measured_from_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The daily refresh records `checked_at` after a quiet day, when `generated_at`
    stands still: a copy generated five days ago and checked yesterday is a day old.
    The age is the later of the two, so an older `checked_at` changes nothing, and the
    stale warning names both dates."""
    data = json.loads(malicious_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    bundled = tmp_path / "malicious_releases.json"
    bundled.write_text(json.dumps({**data, "generated_at": _stamp(5), "checked_at": _stamp(1)}))
    monkeypatch.setattr(malicious_feed, "BUNDLED_FEED", bundled)
    summary = malicious_feed.feed_summary()
    assert (summary["origin"], summary["checkedAt"]) == ("bundled", _stamp(1))
    assert malicious_feed.feed_staleness(summary, 3, now=NOW) == {"ageDays": "1.0", "stale": "false"}
    assert malicious_feed.feed_staleness({**summary, "checkedAt": _stamp(9)}, 3, now=NOW) == {
        "ageDays": "5.0", "stale": "true"}
    assert malicious_feed.feed_staleness({"generatedAt": "", "checkedAt": _stamp(2)}, 3, now=NOW)["ageDays"] == "2.0"
    stale = {**summary, "checkedAt": _stamp(4), **malicious_feed.feed_staleness({**summary, "checkedAt": _stamp(4)}, 3, now=NOW)}
    [note] = malicious_feed.stale_feed_warnings({"maliciousReleases": stale})
    assert note.startswith(f"{NOTE} is the copy bundled with agent-audit-kit {__version__}, checked "
                           f"{_stamp(4)[:10]} (4.0 days ago, ")


def test_a_summary_without_generated_at_is_stale() -> None:
    assert malicious_feed.feed_staleness({"error": "OSError: gone"}, 3, now=NOW) == {"ageDays": "unknown", "stale": "true"}


# ---- the reports ------------------------------------------------------------------------------


def test_a_one_day_old_feed_is_not_stale_and_prints_no_warning() -> None:
    _feeds(_stamp(1))
    result = run_scan(project_root=FIXTURES / "negative")
    assert result.data_feeds["maliciousReleases"]["ageDays"] == "1.0"
    assert result.data_feeds["maliciousReleases"]["stale"] == "false"
    assert result.data_feeds["knownVulnerabilities"]["stale"] == "false"
    assert "WARNING" not in console_results(result)
    assert _notifications(json.loads(sarif_results(result))) == []


def test_a_five_day_old_feed_is_stale_in_every_report() -> None:
    _feeds(_stamp(5))
    result = run_scan(project_root=FIXTURES / "negative")
    feed = result.data_feeds["maliciousReleases"]
    assert (feed["ageDays"], feed["stale"], feed["origin"]) == ("5.0", "true", "cached")
    console = console_results(result)
    assert (f"{WARNING} is the cached copy from {_stamp(5)[:10]} (5.0 days old). Malware published since then "
            "is not checked. Run `agent-audit-kit update` first, or set update-feeds: 'true' on the GitHub "
            "Action.") in console
    assert "advisory feed is" not in console  # the advisory feed is a day old
    sarif = json.loads(sarif_results(result))
    [notice] = _notifications(sarif)
    assert notice["level"] == "warning" and notice["message"]["text"].startswith(WARNING)
    assert notice["properties"] == {"feed": "maliciousReleases", "origin": "cached",
                                    "generatedAt": _stamp(5), "ageDays": "5.0"}
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert sarif["runs"][0]["properties"]["dataFeeds"]["maliciousReleases"]["stale"] == "true"
    report = json.loads(json_results(result))
    assert report["dataFeeds"]["maliciousReleases"]["ageDays"] == "5.0"
    assert report["dataFeeds"]["knownVulnerabilities"]["stale"] == "false"


def test_a_stale_advisory_feed_is_named_too() -> None:
    _feeds(_stamp(1), advisories=_stamp(9))
    result = run_scan(project_root=FIXTURES / "negative")
    console = console_results(result)
    assert WARNING not in console
    assert "WARNING: advisory feed is the cached copy" in console and "(9.0 days old)" in console
    assert [n["properties"]["feed"] for n in _notifications(json.loads(sarif_results(result)))] == [
        "knownVulnerabilities"]


def test_the_bundled_copy_names_its_entry_count() -> None:
    result = run_scan(project_root=FIXTURES / "negative", max_feed_age_days=0)
    feed = result.data_feeds["maliciousReleases"]
    assert feed["origin"] == "bundled" and feed["stale"] == "false"
    count = len(json.loads(malicious_feed.BUNDLED_FEED.read_text())["entries"])
    assert feed["entries"] == str(count)
    stale = {**feed, "stale": "true", "ageDays": "6.1"}
    [line] = malicious_feed.stale_feed_warnings({"maliciousReleases": stale})
    day = f"{malicious_feed.checked_since(feed):%Y-%m-%d}"
    assert line == (
        f"{NOTE} is the copy bundled with agent-audit-kit {__version__}, checked {day} (6.1 days ago, "
        f"{count:,} entries). Malware published since then is not checked. Run `agent-audit-kit update` "
        "(network, about 300 MB) to fetch newer data, or set update-feeds: 'true' on the GitHub Action."
    )


def _bundled_copies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, malicious_age: float,
                    advisories_age: float) -> None:
    """Bundled copies of both feeds generated at the given ages, and no cached copy."""
    data = json.loads(malicious_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    malicious = tmp_path / "malicious_releases.json"
    malicious.write_text(json.dumps({**data, "generated_at": _stamp(malicious_age), "checked_at": _stamp(malicious_age)}))
    advisories = tmp_path / "advisories.json"
    advisories.write_text(json.dumps({"generated_at": _stamp(advisories_age), "source": "test", "entries": [],
                                      "nvd": [], "launch": []}))
    monkeypatch.setattr(malicious_feed, "BUNDLED_FEED", malicious)
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", advisories)


def test_a_stale_bundled_copy_is_a_note_and_a_stale_cached_copy_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bundled copy is as old as its release by design: its line is a NOTE naming the
    release and how to fetch newer data, `note` in SARIF. A cached copy someone let
    age keeps the WARNING and `warning`."""
    _bundled_copies(tmp_path, monkeypatch, malicious_age=5, advisories_age=1)
    advisory_feed.cache_path().parent.mkdir(parents=True, exist_ok=True)
    advisory_feed.cache_path().write_text(json.dumps({"generated_at": _stamp(9), "source": "t", "entries": [],
                                                      "nvd": [], "launch": []}))
    result = run_scan(project_root=FIXTURES / "negative")
    feeds = result.data_feeds
    assert (feeds["maliciousReleases"]["origin"], feeds["maliciousReleases"]["stale"]) == ("bundled", "true")
    assert (feeds["knownVulnerabilities"]["origin"], feeds["knownVulnerabilities"]["stale"]) == ("cached", "true")
    note, warning = malicious_feed.stale_feed_warnings(feeds)
    assert note.startswith(f"{NOTE} is the copy bundled with agent-audit-kit {__version__}, checked {_stamp(5)[:10]} "
                           "(5.0 days ago, ")
    assert warning.startswith("WARNING: advisory feed is the cached copy from ") and "(9.0 days old)" in warning
    console = console_results(result)
    assert note in console and warning in console
    sarif = json.loads(sarif_results(result))
    assert [(n["properties"]["feed"], n["level"]) for n in _notifications(sarif)] == [
        ("maliciousReleases", "note"), ("knownVulnerabilities", "warning")]


@pytest.mark.parametrize(
    "feed, level",
    [
        ({"origin": "bundled", "ageDays": "5.0", "stale": "true", "generatedAt": "2026-11-15T12:00:00Z"}, "note"),
        ({"origin": "cached", "ageDays": "5.0", "stale": "true", "generatedAt": "2026-11-15T12:00:00Z"}, "warning"),
        ({"origin": "bundled", "ageDays": "unknown", "stale": "true", "generatedAt": ""}, "warning"),
        ({"error": "ValueError: no entries", "ageDays": "unknown", "stale": "true"}, "warning"),
    ],
    ids=["bundled", "cached", "bundled-unknown-age", "unreadable"],
)
def test_the_level_follows_the_copy(feed: dict[str, str], level: str) -> None:
    assert malicious_feed.stale_feed_level(feed) == level
    [line] = malicious_feed.stale_feed_warnings({"knownVulnerabilities": feed})
    assert line.startswith("NOTE: advisory feed" if level == "note" else "WARNING: advisory feed")


def test_fail_on_stale_feed_exits_2_on_a_stale_bundled_copy_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The NOTE changes the label, not the verdict: CI gates keep their meaning."""
    _bundled_copies(tmp_path, monkeypatch, malicious_age=5, advisories_age=1)
    stale = _scan("--fail-on-stale-feed")
    assert stale.exit_code == EXIT_ERROR, stale.output
    assert NOTE in stale.output and "STALE FEED: 1 feed(s) older than --max-feed-age 3 day(s)" in stale.output
    assert _scan("--fail-on-stale-feed", "--max-feed-age", "7").exit_code == 0


def test_a_bundled_copy_within_the_release_lag_prints_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A release ships copies at most 2 days older than its tag, so a scan on the day
    of the release prints no feed line at all."""
    _bundled_copies(tmp_path, monkeypatch, malicious_age=2, advisories_age=2)
    result = _scan()
    assert result.exit_code == 0, result.output
    assert "WARNING" not in result.output and "NOTE:" not in result.output


def test_max_feed_age_zero_turns_the_age_test_off() -> None:
    _feeds(_stamp(40), advisories=_stamp(40))
    result = _scan("--max-feed-age", "0")
    assert result.exit_code == 0, result.output
    assert "WARNING" not in result.output
    assert "Malicious-release feed: cached copy" in result.output


def test_an_unreadable_generated_at_is_stale_of_unknown_age() -> None:
    _feeds("not a time")
    result = run_scan(project_root=FIXTURES / "negative")
    assert result.data_feeds["maliciousReleases"]["ageDays"] == "unknown"
    assert result.data_feeds["maliciousReleases"]["stale"] == "true"
    assert f"{WARNING} is the cached copy, of unknown age (no readable generated_at)." in console_results(result)


def test_an_unreadable_feed_is_stale() -> None:
    feeds = {"maliciousReleases": {"error": "ValueError: no entries", **malicious_feed.feed_staleness({}, 3, now=NOW)}}
    [line] = malicious_feed.stale_feed_warnings(feeds)
    assert line.startswith(f"{WARNING} could not be read (ValueError: no entries), so nothing is checked against it.")


# ---- --fail-on-stale-feed and where the line goes ----------------------------------------------------------


def test_fail_on_stale_feed_exits_2_only_when_a_feed_is_stale(tmp_path: Path) -> None:
    _feeds(_stamp(5))
    out = tmp_path / "report.sarif"
    stale = _scan("--fail-on-stale-feed", "--format", "sarif", "-o", str(out))
    assert stale.exit_code == EXIT_ERROR, stale.output
    assert "STALE FEED: 1 feed(s) older than --max-feed-age 3 day(s)" in stale.output
    assert _notifications(json.loads(out.read_text()))  # the report was written first
    assert _scan("--fail-on-stale-feed", "--max-feed-age", "7").exit_code == 0
    assert _scan().exit_code == 0  # stale without the flag: the warning, not the exit
    _feeds(_stamp(1))
    assert _scan("--fail-on-stale-feed").exit_code == 0


def test_the_warning_goes_to_stderr_when_no_console_footer_shows_it(tmp_path: Path) -> None:
    _feeds(_stamp(5))
    for args in (("--format", "sarif", "-o", str(tmp_path / "r.sarif")), ("--format", "json"), ("--quiet",)):
        result = _split_runner().invoke(cli, ["scan", str(FIXTURES / "negative"), *args])
        assert result.exit_code == 0, result.output
        assert result.stderr.count(WARNING) == 1, args
    footer = _split_runner().invoke(cli, ["scan", str(FIXTURES / "negative")])
    assert footer.stdout.count(WARNING) == 1 and WARNING not in footer.stderr


def test_the_config_file_sets_the_age_and_a_bad_one_is_an_error(tmp_path: Path) -> None:
    _feeds(_stamp(5))
    (tmp_path / ".agent-audit-kit.yml").write_text("max-feed-age: 7\nfail-on-stale-feed: true\n")
    assert _scan(path=tmp_path).exit_code == 0
    (tmp_path / ".agent-audit-kit.yml").write_text("max-feed-age: 2\nfail-on-stale-feed: true\n")
    assert _scan(path=tmp_path).exit_code == EXIT_ERROR
    assert _scan("--max-feed-age", "9", path=tmp_path).exit_code == 0  # the flag wins
    (tmp_path / ".agent-audit-kit.yml").write_text("max-feed-age: -1\n")
    bad = _scan(path=tmp_path)
    assert bad.exit_code == EXIT_ERROR and "max-feed-age in the config must be a whole number" in bad.output


def test_a_scan_that_checks_feed_age_never_touches_the_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a scan opened a network connection")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    _feeds(_stamp(5))
    result = _scan("--fail-on-stale-feed", "--format", "sarif")
    assert result.exit_code == EXIT_ERROR and WARNING in result.output


# ---- the bundled agent-framework entry ------------------------------------------------------------


def test_agent_framework_1_26_2_is_reported_from_the_bundled_copy() -> None:
    """HOME is empty (conftest), so this reads the bundled feed, as a fresh install or
    an Action run without update-feeds does."""
    result = run_scan(project_root=FIXTURES / "agent-framework-pin")
    assert result.data_feeds["maliciousReleases"]["origin"] == "bundled"
    [finding] = [f for f in result.findings if f.rule_id == RULE]
    assert (finding.file_path, finding.line_number) == ("requirements.txt", 1)
    assert "MAL-2026-20101 (GHSA-764m-3ppc-5m73), which lists agent-framework 1.26.2" in finding.evidence
    clean = run_scan(project_root=FIXTURES / "agent-framework-clean")
    assert [f for f in clean.findings if f.rule_id == RULE] == []


def test_the_bundled_agent_framework_entry_is_the_osv_record() -> None:
    """MAL-2026-20101, saved unedited from https://api.osv.dev/v1/vulns/MAL-2026-20101 on
    2026-11-18, as `aak update` would read it, plus the GHSA id GitHub's advisory
    (GHSA-764m-3ppc-5m73) derives from it, which the OSV record does not alias."""
    record = json.loads((FIXTURES / "osv" / "MAL-2026-20101.json").read_text())
    [expected] = malicious_feed.osv_entries(record, "PyPI")
    expected["aliases"] = ["GHSA-764m-3ppc-5m73"]
    data = json.loads(malicious_feed.BUNDLED_FEED.read_text())
    assert {e["id"]: e for e in data["entries"]}["MAL-2026-20101"] == expected
    assert expected["versions"] == ["1.26.1", "1.26.2"]
    assert "MAL-2026-20101" in data["source"]


# ---- the Action's update-feeds input ----------------------------------------------------------


def _entrypoint(tmp_path: Path, update_feeds: str | None, update_exit: int = 0) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run entrypoint.sh against a stand-in CLI that logs each call and writes an
    empty SARIF for the scan."""
    log = tmp_path / "calls.log"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "agent-audit-kit"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$*" >> "{log}"\n'
        f'if [ "$1" = "update" ]; then exit {update_exit}; fi\n'
        "out=''\n"
        'while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done\n'
        """printf '%s' '{"version":"2.1.0","runs":[{"results":[]}]}' > "$out"\n""",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_EVENT_NAME", "GITHUB_TOKEN", "GITHUB_OUTPUT")}
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "summary.md")
    # Slot 5 is upload-sarif, '' by default since it became the deprecated name of
    # write-sarif; set, it adds a deprecation warning these tests would count.
    args = [".", "low", "high", "sarif", "", "false", "", "", "", "", "", "false", "auto"]
    if update_feeds is not None:
        args.append(update_feeds)
    proc = subprocess.run(["bash", str(REPO / "entrypoint.sh"), *args], cwd=tmp_path, env=env,
                          capture_output=True, text=True)
    return proc, log.read_text().splitlines()


needs_bash = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None,
    reason="needs bash; entrypoint.sh runs only in the Linux image",
)


@needs_bash
@pytest.mark.parametrize("update_feeds", ["true", None])  # None: the input left out, as an older action.yml passes
def test_update_feeds_runs_update_before_the_scan(tmp_path: Path, update_feeds: str | None) -> None:
    proc, calls = _entrypoint(tmp_path, update_feeds)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[0] == "update --nvd-days 0" and calls[1].startswith("scan . ")
    assert "::warning" not in proc.stdout


@needs_bash
def test_a_failed_update_warns_once_and_scans_anyway(tmp_path: Path) -> None:
    proc, calls = _entrypoint(tmp_path, "true", update_exit=2)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert [c.split()[0] for c in calls] == ["update", "scan"]
    warnings = [line for line in proc.stdout.splitlines() if line.startswith("::warning")]
    assert warnings == ["::warning title=AgentAuditKit feeds::agent-audit-kit update exited 2; scanning with "
                        "the feeds already on hand (the scan names any stale one)."]


@needs_bash
def test_update_feeds_false_scans_offline(tmp_path: Path) -> None:
    proc, calls = _entrypoint(tmp_path, "false")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert [c.split()[0] for c in calls] == ["scan"]


def test_update_feeds_is_slot_14_and_defaults_to_true() -> None:
    """Slot 14, the one this harness's short args list stops before; the whole slot
    table is pinned in tests/test_action_inputs.py."""
    import yaml

    action = yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))
    assert action["inputs"]["update-feeds"]["default"] == "true"
    assert action["runs"]["args"][13] == "${{ inputs.update-feeds }}"
    assert action["runs"]["args"][12] == "${{ inputs.fingerprint-strategy }}"
