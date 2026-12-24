from __future__ import annotations

import errno
import hashlib
import os
import shutil
from pathlib import Path
from typing import Any, Iterator

import pytest
from click.testing import CliRunner

from _os_legs import reads_a_clock, refuse_symlinks
from _shards import SHARD_ENV, parse_shard, part_of
from _trashable import make_trashable

FIXTURES_DIR = Path(__file__).parent / "fixtures"

# The fixture trees are scanner input, never tests, and pytest imports every
# conftest.py in a directory it collects. The AAK-STARTUP-HOOK-CONFTEST-001
# fixtures are conftest.py files that send the environment somewhere, so
# collecting tests/fixtures would run them; nothing there is a test.
collect_ignore = ["fixtures"]

# A parametrize value longer than this gets a short id instead of its own text.
_MAX_PARAM_ID = 200
# No collected test id may be longer than this.
_MAX_NODEID = 500


def pytest_make_parametrize_id(config: pytest.Config, val: Any, argname: str) -> str | None:
    """Keep crafted inputs out of test ids.

    The linear-time tests feed megabyte-long strings through
    ``@pytest.mark.parametrize``, and pytest uses a string value as its own id.
    The collected ids came to 31 MB, and CI runs ``pytest -v``, which writes
    every id into the Actions log: the test jobs went from about 8 minutes to
    as many as 77. A long value now gets ``<argname>-<length>chars-<hash>``,
    unique per value, and short values keep their readable ids.
    """
    if isinstance(val, (str, bytes)) and len(val) > _MAX_PARAM_ID:
        raw = val.encode("utf-8", "surrogatepass") if isinstance(val, str) else val
        return f"{argname}-{len(val)}chars-{hashlib.sha256(raw).hexdigest()[:10]}"
    return None


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark the tests that bound elapsed time `timing`, and fail collection when a
    test id grows past ``_MAX_NODEID`` characters.

    The mark comes first (`tryfirst`), so `-m "not timing"`, which the Windows
    and macOS legs pass, sees it; `_os_legs.reads_a_clock` says which tests read
    a clock.

    The hook above shortens long string parameters. A long id can still come
    from something it does not see (a long test name, a custom ``ids=``), so
    this refuses it outright rather than letting it reach the CI log.
    """
    timed: dict[object, bool] = {}
    for item in items:
        function = getattr(item, "function", None)
        if function is None:
            continue
        if function not in timed:
            timed[function] = reads_a_clock(function)
        if timed[function] and item.get_closest_marker("timing") is None:
            item.add_marker(pytest.mark.timing)
    long_ids = [item.nodeid for item in items if len(item.nodeid) > _MAX_NODEID]
    if long_ids:
        shown = ", ".join(f"{nodeid[:120]}... ({len(nodeid)} chars)" for nodeid in long_ids[:5])
        raise pytest.UsageError(
            f"{len(long_ids)} test id(s) are longer than {_MAX_NODEID} characters: {shown}. "
            "Give the parametrize case a short id (pytest.param(..., id=...))."
        )
    _keep_this_shard(config, items)


def _keep_this_shard(config: pytest.Config, items: list[pytest.Item]) -> None:
    """With ``AAK_TEST_SHARD=<part>/<parts>`` set, keep only that part's tests
    (`_shards.part_of`) and report the rest as deselected; unset, keep all.
    CI's timing jobs set it, one part per runner (`.github/workflows/ci.yml`)."""
    raw = os.environ.get(SHARD_ENV)
    if not raw:
        return
    try:
        part, parts = parse_shard(raw)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
    kept = [item for item in items if part_of(item.nodeid, parts) == part]
    dropped = [item for item in items if part_of(item.nodeid, parts) != part]
    if dropped:
        config.hook.pytest_deselected(items=dropped)
        items[:] = kept


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test out of the developer's home directory.

    `test_update_command` runs `aak update`, which downloads the published
    vulnerability database and writes it to `~/.agent-audit-kit/vuln_db.json`,
    and `load_database()` reads that cache before the bundled copy. So each
    local run replaced the developer's cache, and every later run on any
    branch checked the rules against whatever main last published instead of
    the branch's own `data/vuln_db.json`. On 2026-10-17 that failed the
    AAK-SUPPLY-006 limitation test on branches older than #1020, which had
    dropped a row. CI never saw it because its home starts empty.

    HOME points at an empty directory per test and AAK_HOME is unset, so the
    tests read only the checkout's own data.
    A test that needs `gh`'s login (the live-tracker check in
    `test_cve_watcher_backpressure.py`) skips locally as it does in CI: the
    token lives in the macOS keychain, which `gh` does not find under this home.
    """
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    # Windows reads the home from USERPROFILE (`Path.home()`, `expanduser`), and
    # keeps per-user data under APPDATA and LOCALAPPDATA; Linux under the XDG
    # directories. Each points inside the empty home on every OS, so no test
    # reads the runner's profile or a developer's real client configs.
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    for key in ("AAK_HOME", "CODEX_HOME", "COPILOT_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_SYSTEM_SETTINGS_PATH"):
        monkeypatch.delenv(key, raising=False)
    # `aak scan --include-user-config` reads npm's and uv's caches, which their
    # own variables can place outside HOME (a CI image sets npm_config_cache).
    # Point both inside the empty home; a test that needs one sets it again.
    for key in [k for k in os.environ if k.lower() == "npm_config_cache"]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("npm_config_cache", str(home / ".npm"))
    monkeypatch.setenv("UV_CACHE_DIR", str(home / ".cache" / "uv"))
    from agent_audit_kit import surfaces

    # The surface table's system rows (`/etc/codex/hooks.json`, `{programdata}/...`)
    # are looked for below an empty stand-in for the file system's root, so
    # `aak scan --machine` and `aak discover` never read the runner's own.
    # AAK's own files need nothing more: `paths.aak_home()` reads HOME and
    # AAK_HOME each time a path is needed.
    monkeypatch.setattr(surfaces, "_SYSTEM_ROOT", home / "system-root")
    return home


@pytest.fixture(scope="session", autouse=True)
def _temp_folders_left_trashable(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """When the session ends, remove the pipes and sockets tests left in this worker's temp folders.

    Those tests prove a reader refuses a pipe or a socket, and pytest keeps a run's
    folders after it ends; Finder stops on each such entry when the folder is moved
    to the Trash. Folders a test locked get their owner's access back too.
    `tests/_trashable.py` says what it changes and what it leaves.
    """
    base = tmp_path_factory.getbasetemp()
    yield
    make_trashable(base)


@pytest.fixture(autouse=True)
def _no_symlinks_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Windows, skip a test at the point it creates a symlink (`_os_legs.refuse_symlinks`).

    The link tests run on Linux and macOS; on Windows each one skips, with a
    reason, rather than failing or passing depending on how the runner is set up.
    """
    if os.name == "nt":
        refuse_symlinks(monkeypatch)


@pytest.fixture(autouse=True)
def _no_nvd_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep `aak update` from paging NVD in a test.

    `aak update` reads NVD's CNA records (`nvd_feed.fetch`, about 20 minutes and
    200 MB for its default 120 days) unless it is given `--nvd-days 0`. A test
    that reaches NVD without passing its own opener fails here instead, and the
    pause NVD asks for between requests is skipped. The clock a top-up reads
    (`nvd_feed._default_clock`) stands before any window's end, so a test reads
    no top-up unless it passes `fetch` a clock.
    """
    from datetime import datetime, timezone

    from agent_audit_kit import nvd_feed

    def refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("a test read NVD without passing an opener: give `aak update` --nvd-days 0")

    monkeypatch.setattr(nvd_feed, "_default_opener", lambda: refuse)
    monkeypatch.setattr(nvd_feed, "_default_sleep", lambda _seconds: None)
    monkeypatch.setattr(nvd_feed, "_default_clock", lambda: datetime(1970, 1, 1, tzinfo=timezone.utc))


@pytest.fixture(autouse=True)
def _kev_read_from_the_frozen_slice(monkeypatch: pytest.MonkeyPatch) -> None:
    """Serve `aak update`'s one GET of CISA's KEV catalog from the frozen slice.

    `aak update` reads the catalog every run, before the OSV exports; a test that
    stubs the exports and NVD would otherwise reach cisa.gov. A test about the read
    itself passes its own opener to `advisory_feed.fetch_kev`, or replaces this one.
    """
    import io

    from agent_audit_kit import advisory_feed

    def frozen(_request: object, timeout: float | None = None) -> io.BytesIO:
        return io.BytesIO(FROZEN_KEV.read_bytes())

    monkeypatch.setattr(advisory_feed, "_default_kev_opener", lambda: frozen)


@pytest.fixture
def full_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make `os.write` write 10 bytes, then fail with ENOSPC, as a full disk does.

    The AAK write helpers write through `os.write`; nothing else a test runs in
    process does, since Python's files write through their own C calls.
    """
    real, calls = os.write, []

    def write(fd: int, data: bytes) -> int:
        calls.append(fd)
        if len(calls) == 1:
            return real(fd, bytes(data[:10]))
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(os, "write", write)


@pytest.fixture
def split_runner() -> CliRunner:
    """A CliRunner whose `stdout` holds stdout alone, on Click 8.1 (the Python 3.9
    leg) as on 8.2, which always keeps stderr apart and dropped the argument.

    For a test that parses `aak scan --format json` or `sarif` from stdout: a scan
    of a project with no agent surface prints its NOTICE on stderr, which
    `result.output` interleaves with the report.
    """
    from _cli import split_runner as _split_runner

    return _split_runner()


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture
def tmp_project(tmp_path: Path) -> Path:
    """Create a minimal temporary project directory."""
    return tmp_path


@pytest.fixture
def vulnerable_mcp_project(tmp_path: Path) -> Path:
    """Tmp project with vulnerable .mcp.json."""
    shutil.copy(FIXTURES_DIR / "vulnerable_mcp.json", tmp_path / ".mcp.json")
    return tmp_path


@pytest.fixture
def clean_mcp_project(tmp_path: Path) -> Path:
    """Tmp project with clean .mcp.json."""
    shutil.copy(FIXTURES_DIR / "clean_mcp.json", tmp_path / ".mcp.json")
    return tmp_path


@pytest.fixture
def vulnerable_settings_project(tmp_path: Path) -> Path:
    """Tmp project with vulnerable .claude/settings.json."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    shutil.copy(FIXTURES_DIR / "vulnerable_settings.json", claude_dir / "settings.json")
    return tmp_path


@pytest.fixture
def clean_settings_project(tmp_path: Path) -> Path:
    """Tmp project with clean .claude/settings.json."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    shutil.copy(FIXTURES_DIR / "clean_settings.json", claude_dir / "settings.json")
    return tmp_path


@pytest.fixture
def project_with_secrets(tmp_path: Path) -> Path:
    """Tmp project with secret-containing files."""
    shutil.copy(FIXTURES_DIR / "env_with_secrets", tmp_path / ".env")
    # Create a .gitignore WITHOUT .env
    (tmp_path / ".gitignore").write_text("node_modules/\ndist/\n")
    return tmp_path


@pytest.fixture
def project_with_package_risks(tmp_path: Path) -> Path:
    """Tmp project with risky package.json."""
    shutil.copy(FIXTURES_DIR / "package_with_risks.json", tmp_path / "package.json")
    return tmp_path


@pytest.fixture(autouse=True)
def _feed_age_unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the calendar out of every test that does not ask about feed age.

    A scan calls the malicious-release and advisory feeds stale when they are
    older than `DEFAULT_MAX_FEED_AGE_DAYS`, and says so in a WARNING line, on
    stderr when the report is JSON or SARIF. The bundled feeds the tests read are
    as old as their last refresh, so with the shipped default a test that parses
    `aak scan --format json` from a CliRunner's output (stderr included) would pass
    on the day a feed is refreshed and fail three days later. Here the default is
    0, which turns the age test off; `tests/test_feed_freshness.py` sets the
    shipped value back, pins the clock and checks the shipped value is 3.
    """
    from agent_audit_kit import malicious_feed

    monkeypatch.setattr(malicious_feed, "DEFAULT_MAX_FEED_AGE_DAYS", 0)


#: The advisory feed every test reads as the bundled copy: the shipped file as it
#: was on 2026-12-06 (five OSV records, twelve NVD and three launch entries).
FROZEN_ADVISORY_FEED = FIXTURES_DIR / "feeds" / "advisories-frozen.json"
#: The advisory feed this checkout ships, which each release cut rebuilds.
SHIPPED_ADVISORY_FEED = Path(__file__).resolve().parent.parent / "agent_audit_kit" / "data" / "advisories.json"
#: CISA's KEV catalog every test reads as the bundled copy: one entry of the 2026.12.11 catalog,
#: Vite's CVE-2026-140097, unedited in the slim form. CISA adds entries every week, and each one
#: turns an advisory some test reads CRITICAL; the batches before 2026-12-12 measured without
#: any catalog (tests/test_cve_batch_2026_12_02.py's LiteLLM stand-down among them).
FROZEN_KEV = FIXTURES_DIR / "feeds" / "kev-frozen.json"
#: The catalog this checkout ships, which each release cut rebuilds (scripts/refresh_bundled_kev.py).
SHIPPED_KEV = Path(__file__).resolve().parent.parent / "agent_audit_kit" / "data" / "kev.json"
#: The advisory feed 0.7.2 shipped (generated 2026-12-09T10:07:52Z), gzipped. The CVE batches
#: of 2026-12-10 to 2026-12-12 measured that file, and their tests read it here: read from the
#: shipped path, they failed at 0.7.3's refresh for a reason no code change made.
FEED_SHIPPED_IN_0_7_2 = FIXTURES_DIR / "feeds" / "advisories-shipped-0.7.2.json.gz"
#: SHA-256 of the uncompressed file, the bytes of agent_audit_kit/data/advisories.json at v0.7.2.
FEED_SHIPPED_IN_0_7_2_SHA256 = "b271a87e164b47b7cf332a0ce37519c0bb640b51c5ed5f3ed2185a7da414f493"
#: The advisory feed 0.7.7 shipped (generated 2026-12-14T17:54:15Z; 0.7.8 shipped the same bytes),
#: gzipped. The CVE batches of 2026-12-15 measured it; 0.7.9's refresh brought their records in.
FEED_SHIPPED_IN_0_7_7 = FIXTURES_DIR / "feeds" / "advisories-shipped-0.7.7.json.gz"
#: SHA-256 of the uncompressed file, the bytes of agent_audit_kit/data/advisories.json at v0.7.7.
FEED_SHIPPED_IN_0_7_7_SHA256 = "d76e18eb35fad65d09b8082c8ffeb0b88fe64329d91a6f5d24765034c30bb1c0"
#: The advisory feed `main` bundled from #1578 (generated 2026-12-22T05:03:27Z) until 0.7.15's
#: refresh, gzipped; no release shipped these bytes. The CVE batch of 2026-12-22 (b) measured it.
FEED_BUNDLED_ON_2026_12_22 = FIXTURES_DIR / "feeds" / "advisories-bundled-2026-12-22.json.gz"
#: SHA-256 of the uncompressed file, the bytes of agent_audit_kit/data/advisories.json at eee293420.
FEED_BUNDLED_ON_2026_12_22_SHA256 = "d6dc21ce9929268fdff402d312805893a443d26cd89a5786fd0634976fbb6d8f"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "shipped_feeds: read the advisory feed and KEV catalog shipped in agent_audit_kit/data, not the frozen test copies",
    )


@pytest.fixture(scope="session", autouse=True)
def _frozen_advisory_bundle_for_the_session() -> Iterator[None]:
    """Point `advisory_feed.BUNDLED_FEED` at a frozen copy of the shipped file.

    From 0.6.40 every release cut rebuilds `agent_audit_kit/data/advisories.json`
    from OSV and NVD (`make bundled-feeds`), so a test that read the shipped file
    would change its expectations, or start failing, at each release for a reason
    no code change made. The frozen copy keeps the records the tests were written
    against. Session-wide, because a module-scoped fixture is built before any
    function-scoped one: `test_skip_dirs.py`'s baseline scan read the shipped file
    while its tests read the frozen one. A test about the shipped file itself (its
    form, its size budget, its lane) takes the `shipped_feeds` marker and reads the
    real one; such a test must not depend on which advisories the file holds, nor on
    the date. Collection runs before any fixture, so a parametrize that reads the
    feed names the frozen file itself (`test_pin_floors_vs_advisories.py`).
    """
    from agent_audit_kit import advisory_feed

    shipped, shipped_kev = advisory_feed.BUNDLED_FEED, advisory_feed.BUNDLED_KEV
    advisory_feed.BUNDLED_FEED, advisory_feed.BUNDLED_KEV = FROZEN_ADVISORY_FEED, FROZEN_KEV
    try:
        yield
    finally:
        advisory_feed.BUNDLED_FEED, advisory_feed.BUNDLED_KEV = shipped, shipped_kev


@pytest.fixture(autouse=True)
def _frozen_advisory_bundle(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped advisory feed and KEV catalog for a test marked `shipped_feeds`, else
    the frozen ones."""
    from agent_audit_kit import advisory_feed

    marked = request.node.get_closest_marker("shipped_feeds") is not None
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", SHIPPED_ADVISORY_FEED if marked else FROZEN_ADVISORY_FEED)
    monkeypatch.setattr(advisory_feed, "BUNDLED_KEV", SHIPPED_KEV if marked else FROZEN_KEV)


@pytest.fixture(scope="session")
def _feed_shipped_in_0_7_2_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The feed 0.7.2 shipped, unpacked once per session after its digest is checked."""
    import gzip

    data = gzip.decompress(FEED_SHIPPED_IN_0_7_2.read_bytes())
    assert hashlib.sha256(data).hexdigest() == FEED_SHIPPED_IN_0_7_2_SHA256
    path = tmp_path_factory.mktemp("feed-0.7.2") / "advisories.json"
    path.write_bytes(data)
    return path


@pytest.fixture(scope="session")
def _feed_shipped_in_0_7_7_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The feed 0.7.7 shipped, unpacked once per session after its digest is checked."""
    import gzip

    data = gzip.decompress(FEED_SHIPPED_IN_0_7_7.read_bytes())
    assert hashlib.sha256(data).hexdigest() == FEED_SHIPPED_IN_0_7_7_SHA256
    path = tmp_path_factory.mktemp("feed-0.7.7") / "advisories.json"
    path.write_bytes(data)
    return path


@pytest.fixture(scope="session")
def _feed_bundled_on_2026_12_22_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The feed `main` bundled on 2026-12-22, unpacked once per session after its digest is checked."""
    import gzip

    data = gzip.decompress(FEED_BUNDLED_ON_2026_12_22.read_bytes())
    assert hashlib.sha256(data).hexdigest() == FEED_BUNDLED_ON_2026_12_22_SHA256
    path = tmp_path_factory.mktemp("feed-2026-12-22") / "advisories.json"
    path.write_bytes(data)
    return path


@pytest.fixture
def feed_as_bundled_on_2026_12_22(_frozen_advisory_bundle: None, _feed_bundled_on_2026_12_22_file: Path,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the advisory feed `main` bundled on 2026-12-22 as the bundled copy, as
    `feed_as_shipped_in_0_7_2` does for 0.7.2's."""
    from agent_audit_kit import advisory_feed

    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_bundled_on_2026_12_22_file)


@pytest.fixture
def feed_as_shipped_in_0_7_7(_frozen_advisory_bundle: None, _feed_shipped_in_0_7_7_file: Path,
                             monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the advisory feed 0.7.7 shipped as the bundled copy, as `feed_as_shipped_in_0_7_2`
    does for 0.7.2's."""
    from agent_audit_kit import advisory_feed

    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_shipped_in_0_7_7_file)


@pytest.fixture
def feed_as_shipped_in_0_7_2(_frozen_advisory_bundle: None, _feed_shipped_in_0_7_2_file: Path,
                             monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the advisory feed 0.7.2 shipped as the bundled copy, for a test that measures it.

    A test that states which advisories the bundled feed held when its CVE batch was written
    takes this through `usefixtures`, not the `shipped_feeds` marker, so a later release's
    refresh does not change the fact it records. It requests `_frozen_advisory_bundle` so that
    fixture has set the frozen path before this one replaces it.
    """
    from agent_audit_kit import advisory_feed

    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_shipped_in_0_7_2_file)
