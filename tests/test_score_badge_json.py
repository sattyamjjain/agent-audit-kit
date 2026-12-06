"""`aak score --badge-json`: a shields.io endpoint badge and its provenance file.

The badge is the document shields.io's endpoint badge reads
(https://shields.io/badges/endpoint-badge): `schemaVersion` 1, a `label`, a
non-empty `message` and a `color`, and nothing else. The provenance file beside
it names the release, the SHA-256 of that release's rule bundle (what `aak
export-rules` prints), the commit and the counts. Both are the same bytes on
every run over the same project, commit and release, except the provenance's
`date`. The commit is read from the checkout's files, never by running git.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import __version__
from agent_audit_kit.bundle import write_bundle
from agent_audit_kit.cli import cli
from agent_audit_kit.scoring.badge_json import (
    GRADE_COLORS,
    endpoint_document,
    head_commit,
    provenance_path,
)

runner = CliRunner()

# The named colours shields.io lists for `color`.
SHIELDS_NAMED_COLORS = {
    "brightgreen", "green", "yellowgreen", "yellow", "orange", "red", "blue", "lightgrey",
}
SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA2 = "89abcdef0123456789abcdef0123456789abcdef"

_SERVER = (
    "import subprocess\n"
    "from mcp.server.fastmcp import FastMCP\n"
    "mcp = FastMCP('notes')\n"
    "@mcp.tool()\n"
    "def search_notes(pattern: str) -> str:\n"
    "    return subprocess.run(f'grep -rn {{pattern}} notes/', shell=True).stdout{comment}\n"
)


def _project(tmp_path: Path, comment: str = "") -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "server.py").write_text(_SERVER.format(comment=comment), encoding="utf-8")
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"notes": {"command": "uv", "args": ["run", "server.py"]}}}),
        encoding="utf-8",
    )
    return project


def _score(project: Path, out: Path) -> tuple[bytes, dict]:
    res = runner.invoke(cli, ["score", str(project), "--badge-json", "-o", str(out)])
    assert res.exit_code == 0, res.output
    return out.read_bytes(), json.loads(provenance_path(out).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# The endpoint document
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("grade", sorted(GRADE_COLORS))
def test_the_badge_is_a_shields_endpoint_document(grade: str) -> None:
    doc = endpoint_document(grade)
    assert set(doc) == {"schemaVersion", "label", "message", "color"}
    assert doc["schemaVersion"] == 1 and isinstance(doc["schemaVersion"], int)
    assert doc["label"] == "AAK"
    assert doc["message"] == f"{grade} \u00b7 {__version__}"
    assert doc["color"] in SHIELDS_NAMED_COLORS


def test_score_badge_json_writes_the_badge_and_its_provenance(tmp_path: Path) -> None:
    project = _project(tmp_path)
    out = tmp_path / "out" / ".aak" / "badge.json"   # the directory is created
    res = runner.invoke(cli, ["score", str(project), "--badge-json", "-o", str(out)])

    assert res.exit_code == 0, res.output
    assert f"Badge written to {out}" in res.output
    prov_file = out.parent / "badge-provenance.json"
    assert f"Provenance written to {prov_file}" in res.output
    badge = json.loads(out.read_text(encoding="utf-8"))
    prov = json.loads(prov_file.read_text(encoding="utf-8"))

    assert badge["message"] == f"{prov['grade']} \u00b7 {__version__}"
    assert badge["color"] == GRADE_COLORS[prov["grade"]]
    assert prov["schema"] == "agent-audit-kit/badge-provenance/1"
    assert prov["aakVersion"] == __version__
    assert prov["badgeSha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", prov["date"])
    assert set(prov["findings"]) == {"critical", "high", "medium", "low", "info"}
    assert prov["findings"]["critical"] >= 1   # the shell=True tool
    penalty = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}
    assert prov["score"] == max(0, 100 - sum(penalty[s] * n for s, n in prov["findings"].items()))
    assert prov["suppressed"] == 0


def test_the_rule_bundle_digest_is_the_one_export_rules_prints(tmp_path: Path) -> None:
    _, prov = _score(_project(tmp_path), tmp_path / "badge.json")
    assert prov["ruleBundleSha256"] == write_bundle(tmp_path / "rules.json")


def test_both_files_are_the_same_on_every_run_except_the_date(tmp_path: Path) -> None:
    project = _project(tmp_path)
    first_badge, first = _score(project, tmp_path / "a" / "badge.json")
    second_badge, second = _score(project, tmp_path / "b" / "badge.json")

    assert first_badge == second_badge
    first.pop("date")
    second.pop("date")
    assert first == second


def test_a_suppressed_finding_is_counted_in_the_provenance(tmp_path: Path) -> None:
    project = _project(tmp_path, comment="  # aak-ignore: AAK-STDIO-001 test fixture, never run")
    _, prov = _score(project, tmp_path / "badge.json")
    assert prov["suppressed"] >= 1


def test_the_badge_follows_the_grade(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    badge, prov = _score(clean, tmp_path / "badge.json")
    assert prov["grade"] == "A" and prov["score"] == 100
    assert json.loads(badge)["color"] == "brightgreen"


@pytest.mark.parametrize(
    "extra",
    [[], ["--badge", "-o", "x.json"], ["--aivss", "-o", "x.json"]],
    ids=["no-output", "with-badge", "with-aivss"],
)
def test_badge_json_needs_an_output_and_no_other_mode(tmp_path: Path, extra: list[str]) -> None:
    res = runner.invoke(cli, ["score", str(tmp_path), "--badge-json", *extra])
    assert res.exit_code == 2
    assert "--badge-json takes -o PATH" in res.output
    assert not (tmp_path / "x.json").exists()


def test_an_incomplete_scan_writes_no_badge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit import engine

    real = engine._get_registry

    def boom(project_root: Path) -> tuple[list, set[str]]:
        raise RuntimeError("scanner crashed")

    monkeypatch.setattr(
        engine, "_get_registry",
        lambda strict_loading=False: [*real(strict_loading), engine.ScannerRegistration("Crash", boom, [])],
    )
    out = tmp_path / "badge.json"
    res = runner.invoke(cli, ["score", str(_project(tmp_path)), "--badge-json", "-o", str(out)])
    assert res.exit_code == 1
    assert not out.exists() and not provenance_path(out).exists()


def test_the_provenance_names_each_feed_without_its_error_text(tmp_path: Path) -> None:
    """A newer advisory feed can lower an unchanged project's grade, so the
    provenance says which feeds graded it, but never a feed's error text, which
    can carry a local path into a published file."""
    from agent_audit_kit.models import ScanResult
    from agent_audit_kit.scoring.badge_json import provenance_document

    result = ScanResult(score=100, grade="A", data_feeds={
        "maliciousReleases": {"generatedAt": "2026-12-04T05:14:43Z", "origin": "bundled",
                              "source": "long text", "ageDays": "2.4", "stale": "false"},
        "knownVulnerabilities": {"error": "OSError: /home/someone/.agent-audit-kit/advisories.json"},
    })
    prov = provenance_document(result, b"{}", None, dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc))
    assert prov["dataFeeds"] == {
        "knownVulnerabilities": {"origin": "unreadable"},
        "maliciousReleases": {"generatedAt": "2026-12-04T05:14:43Z", "origin": "bundled"},
    }

    _, real = _score(_project(tmp_path), tmp_path / "badge.json")
    assert set(real["dataFeeds"]) == {"maliciousReleases", "knownVulnerabilities", "runtimeAdvisories"}
    assert all(set(feed) <= {"generatedAt", "origin"} for feed in real["dataFeeds"].values())


def test_the_provenance_date_is_utc(tmp_path: Path) -> None:
    from agent_audit_kit.models import ScanResult
    from agent_audit_kit.scoring.badge_json import write_badge_files

    result = ScanResult(score=100, grade="A")
    plus_five = dt.datetime(2026, 12, 6, 15, 30, tzinfo=dt.timezone(dt.timedelta(hours=5, minutes=30)))
    _, prov_file = write_badge_files(result, tmp_path, tmp_path / "badge.json", now=plus_five)
    assert json.loads(prov_file.read_text(encoding="utf-8"))["date"] == "2026-12-06T10:00:00Z"


# ---------------------------------------------------------------------------
# The commit, read from the checkout's files
# ---------------------------------------------------------------------------


def _git_dir(root: Path, head: str) -> Path:
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text(head + "\n", encoding="utf-8")
    return git


def test_head_commit_follows_a_loose_branch_ref(tmp_path: Path) -> None:
    git = _git_dir(tmp_path, "ref: refs/heads/main")
    (git / "refs" / "heads" / "main").write_text(SHA1 + "\n", encoding="utf-8")
    sub = tmp_path / "server" / "src"
    sub.mkdir(parents=True)
    assert head_commit(sub) == SHA1   # from a subdirectory of the checkout too


def test_head_commit_reads_a_detached_head(tmp_path: Path) -> None:
    _git_dir(tmp_path, SHA2)
    assert head_commit(tmp_path) == SHA2


def test_head_commit_reads_packed_refs(tmp_path: Path) -> None:
    git = _git_dir(tmp_path, "ref: refs/heads/main")
    (git / "packed-refs").write_text(
        f"# pack-refs with: peeled fully-peeled sorted\n{SHA2} refs/heads/other\n{SHA1} refs/heads/main\n",
        encoding="utf-8",
    )
    assert head_commit(tmp_path) == SHA1


def test_head_commit_follows_a_worktree_git_file(tmp_path: Path) -> None:
    common = _git_dir(tmp_path / "main", "ref: refs/heads/main")
    (common / "refs" / "heads" / "topic").write_text(SHA2 + "\n", encoding="utf-8")
    linked = common / "worktrees" / "topic"
    linked.mkdir(parents=True)
    (linked / "HEAD").write_text("ref: refs/heads/topic\n", encoding="utf-8")
    (linked / "commondir").write_text("../..\n", encoding="utf-8")
    checkout = tmp_path / "topic"
    checkout.mkdir()
    (checkout / ".git").write_text(f"gitdir: {linked}\n", encoding="utf-8")
    assert head_commit(checkout) == SHA2


@pytest.mark.parametrize(
    "head",
    ["ref: refs/heads/../../../outside", "ref: heads/main", "ref: refs/heads/unborn", "not a head"],
    ids=["dot-dot", "outside-refs", "unborn", "garbage"],
)
def test_head_commit_is_none_for_anything_else(tmp_path: Path, head: str) -> None:
    _git_dir(tmp_path, head)
    (tmp_path / "outside").write_text(SHA1, encoding="utf-8")
    (tmp_path / ".git" / "heads").mkdir()
    (tmp_path / ".git" / "heads" / "main").write_text(SHA1, encoding="utf-8")
    assert head_commit(tmp_path) is None


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_head_commit_agrees_with_git(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=tmp_path, check=True, capture_output=True, text=True,
        ).stdout.strip()

    git("init", "-q")
    (tmp_path / "f.txt").write_text("x", encoding="utf-8")
    git("add", "f.txt")
    git("commit", "-q", "-m", "one")
    assert head_commit(tmp_path) == git("rev-parse", "HEAD")
    git("pack-refs", "--all")
    assert head_commit(tmp_path) == git("rev-parse", "HEAD")
    _, prov = _score(tmp_path, tmp_path / ".aak" / "badge.json")
    assert prov["commit"] == git("rev-parse", "HEAD")
