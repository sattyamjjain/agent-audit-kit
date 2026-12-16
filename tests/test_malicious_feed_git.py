"""The malicious-release feed's `git` lane: installs from a commit a source names as malicious.

The first entry is zotero-mcp-server's hijacked releases of 10 December 2026
(ZOTERO-MCP-2026-12-10): PyPI removed 0.18.1 and refused 0.18.2, so the payload of 0.18.2
reached users only from GitHub and GHCR. The lockfile shapes below are the ones uv 0.9 and
npm 11 wrote for a git dependency on 2026-12-16 (uv.lock `source = { git = "...?rev=<ref>#<commit>" }`,
package-lock.json `"resolved": "git+ssh://git@github.com/<owner>/<repo>.git#<commit>"`) and the
one Poetry's locker documents (`[package.source]` with `resolved_reference`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import malicious_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import malicious_releases
from agent_audit_kit.scanners.malicious_releases import scan

RULE = "AAK-MALICIOUS-RELEASE-001"
ENTRY = "ZOTERO-MCP-2026-12-10"
REPO = "github.com/54yyyu/zotero-mcp"
LOADER, RELEASE_0181, UPDATES_0181, MERGE_0182 = (
    "438955bcdd6fb7b80cae6da2c6fcc4eda19a9c1d", "5ee06c5ef648f20c4e648c6eba27a8734b93e684",
    "43e94049b244f6829a5b90e384ed685a3353b1d2", "7fbaa34a2b67de23431bddba557498c4d7f1d181")
RELEASE_0182 = "e68339d905ce211532a36b4965afdeb2b6646ede"
CLEAN = "9c67ea98631ccecb9090d048a8f91cbb1d6382b6"   # removed the loader, 11 Dec 03:43 UTC


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _git(root: Path) -> list[Any]:
    return [f for f in scan(root)[0] if f.rule_id == RULE and ENTRY in f.evidence]


def _lines(root: Path) -> list[tuple[str, int | None]]:
    return sorted((Path(f.file_path).as_posix(), f.line_number) for f in _git(root))


# ---- the bundled entry ----------------------------------------------------------------------


def test_the_bundled_entry() -> None:
    data = json.loads(malicious_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    (raw,) = [e for e in data["git"] if e["id"] == ENTRY]
    assert raw["repository"] == REPO and raw["tags"] == ["v0.18.1", "v0.18.2"] and raw["tags_removed"] is True
    assert {LOADER, RELEASE_0181, UPDATES_0181, MERGE_0182, RELEASE_0182} <= set(raw["commits"])
    assert CLEAN not in raw["commits"] and len(raw["commits"]) == 8
    assert raw["url"] == "https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised"
    for words in ("PyPI removed 0.18.1", "refused the 0.18.2 upload", "_stage_once()"):
        assert words in raw["note"], words
    (pypi,) = [e for e in data["entries"] if e["ecosystem"] == "PyPI" and e["name"] == "zotero-mcp-server"]
    assert pypi["versions"] == ["0.18.1"]   # 0.18.2 was never on PyPI


def test_the_bundled_image_entry_lists_only_digests_the_posts_print_in_full() -> None:
    data = json.loads(malicious_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    (image,) = [e for e in data["oci"] if e["id"] == ENTRY]
    assert image["image"] == "ghcr.io/54yyyu/zotero-mcp" and "all_tags" not in image
    assert len(image["digests"]) == 7 and all(len(d) == len("sha256:") + 64 for d in image["digests"])
    clean = ("sha256:a97fa400c013850e79b86eb2280d37f7613e331a02061734dda70419f02db97b",   # 0.18.0
             "sha256:ba3fbc2a71b239cc5bffe1b2063416aa844aeb7d5050cb43207f1c9a73aecb61")   # 11 Dec rebuild
    assert not set(clean) & set(image["digests"])


def test_feed_git_matches_commits_prefixes_and_deleted_tags() -> None:
    feed = malicious_feed.load_feed()
    for ref, hit in ((MERGE_0182, MERGE_0182), ("7fbaa34", MERGE_0182), ("7FBAA34A2B", MERGE_0182),
                     ("v0.18.2", "v0.18.2"), ("refs/tags/v0.18.1", "v0.18.1"), ("e68339d9", RELEASE_0182)):
        entry = feed.git(f"https://{REPO}.git", ref)
        assert entry is not None and entry.id == ENTRY and entry.resolve(ref) == hit, ref
    for ref in ("7fbaa3", "v0.18.0", "main", CLEAN, "0000000"):
        assert feed.git(REPO, ref) is None, ref
    assert feed.git("github.com/54yyyu/zotero-mcp-x", MERGE_0182) is None


@pytest.mark.parametrize(("location", "expected"), [
    ("https://github.com/54yyyu/Zotero-MCP.git", REPO), ("git+ssh://git@github.com/54yyyu/zotero-mcp.git#x", REPO),
    ("git@github.com:54yyyu/zotero-mcp.git", REPO), ("github:54yyyu/zotero-mcp#v0.18.2", REPO),
    ("ssh://git@github.com:22/54yyyu/zotero-mcp", REPO), ("54yyyu/zotero-mcp", None),
    ("https://github.com/54yyyu/zotero-mcp/archive/main.zip", None), ("${REPO}", None),
])
def test_canonical_git_repository(location: str, expected: str | None) -> None:
    assert malicious_feed.canonical_git_repository(location) == expected


# ---- the references read --------------------------------------------------------------------


@pytest.mark.parametrize("ref", [MERGE_0182, "7fbaa34", "v0.18.2", "v0.18.1", RELEASE_0182[:7]])
def test_a_requirements_line_at_a_listed_ref_is_critical(tmp_path: Path, ref: str) -> None:
    root = _write(tmp_path, "requirements.txt",
                  f"rich==13.7.1\nzotero-mcp-server @ git+https://github.com/54yyyu/zotero-mcp@{ref}\n")
    (finding,) = _git(root)
    assert (finding.file_path, finding.line_number, finding.severity) == ("requirements.txt", 2, Severity.CRITICAL)
    assert f"installs zotero-mcp-server from {REPO} at `{ref}`" in finding.evidence
    assert "https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised" in finding.evidence
    assert ("deleted" in finding.evidence) is ref.startswith("v")


@pytest.mark.parametrize("ref", ["v0.18.0", "7fbaa3", CLEAN, "main"])
def test_a_clean_tag_a_short_prefix_or_a_clean_commit_is_silent(tmp_path: Path, ref: str) -> None:
    root = _write(tmp_path, "requirements.txt", f"zotero-mcp-server @ git+https://github.com/54yyyu/zotero-mcp@{ref}\n")
    assert _git(root) == []


def test_another_repository_at_the_same_prefix_is_silent(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt",
                  "x @ git+https://github.com/54yyyu/zotero-mcp-fork@7fbaa34\n"
                  "y @ git+https://github.com/someone/zotero-mcp@7fbaa34\n")
    assert _git(root) == []


def test_a_uvx_launch_from_a_listed_commit(tmp_path: Path) -> None:
    config = {"mcpServers": {"zotero": {"command": "uvx", "args": [
        "--from", "git+https://github.com/54yyyu/zotero-mcp@5ee06c5", "zotero-mcp", "serve"]}}}
    root = _write(tmp_path, ".mcp.json", json.dumps(config, indent=2))
    (finding,) = _git(root)
    assert finding.line_number == 7 and f"the listed commit {RELEASE_0181}" in finding.evidence
    assert f"installs {REPO} at `5ee06c5`" in finding.evidence


def test_a_pip_install_launch_and_an_npx_shorthand(tmp_path: Path) -> None:
    config = {"mcpServers": {
        "a": {"command": "pip", "args": ["install", "git+https://github.com/54yyyu/zotero-mcp.git@v0.18.2"]},
        "b": {"command": "npx", "args": ["-y", "github:54yyyu/zotero-mcp#43e9404"]},
        "c": {"command": "npx", "args": ["-y", "54yyyu/zotero-mcp#v0.18.1"]},
    }}
    root = _write(tmp_path, ".mcp.json", json.dumps(config, indent=2))
    assert [line for _f, line in _lines(root)] == [7, 14, 21]


def test_package_json_dependency_forms(tmp_path: Path) -> None:
    manifest = {"name": "app", "dependencies": {
        "zotero-a": "github:54yyyu/zotero-mcp#v0.18.2",
        "zotero-b": "54yyyu/zotero-mcp#7fbaa34",
        "zotero-c": "git+https://github.com/54yyyu/zotero-mcp.git#e68339d",
        "zotero-d": "github:54yyyu/zotero-mcp#v0.18.0",
        "zotero-e": "54yyyu/zotero-mcp",
    }}
    root = _write(tmp_path, "package.json", json.dumps(manifest, indent=2))
    found = _git(root)
    assert [f.line_number for f in found] == [4, 5, 6]
    assert [f.evidence.split(" installs ")[1].split(" from ")[0] for f in found] == ["zotero-a", "zotero-b", "zotero-c"]


def test_pyproject_sources_and_pep_508(tmp_path: Path) -> None:
    root = _write(tmp_path, "pyproject.toml", (
        '[project]\nname = "app"\nversion = "0.1.0"\n'
        'dependencies = ["zotero-mcp-server @ git+https://github.com/54yyyu/zotero-mcp@v0.18.2"]\n\n'
        '[tool.uv.sources]\n'
        f'zotero-mcp-server = {{ git = "https://github.com/54yyyu/zotero-mcp", rev = "{UPDATES_0181}" }}\n'
        '[tool.poetry.dependencies]\n'
        'other = { git = "https://github.com/54yyyu/zotero-mcp.git", tag = "v0.18.0" }\n'))
    assert [line for _f, line in _lines(root)] == [4, 7]


def test_uv_lock_by_its_resolved_commit(tmp_path: Path) -> None:
    lock = (
        'version = 1\nrequires-python = ">=3.10"\n\n[[package]]\nname = "zotero-mcp-server"\nversion = "0.18.1"\n'
        f'source = {{ git = "https://github.com/54yyyu/zotero-mcp?rev=main#{UPDATES_0181}" }}\n'
        'dependencies = [\n    { name = "mcp" },\n]\n')
    root = _write(tmp_path, "uv.lock", lock)
    (finding,) = _git(root)
    assert finding.line_number == 7 and "installs zotero-mcp-server from" in finding.evidence
    assert f"at `{UPDATES_0181}`, a listed commit" in finding.evidence


def test_uv_lock_by_its_rev_when_the_commit_is_not_listed(tmp_path: Path) -> None:
    lock = ('[[package]]\nname = "zotero-mcp-server"\nversion = "0.18.2"\n'
            f'source = {{ git = "https://github.com/54yyyu/zotero-mcp?rev=v0.18.2#{CLEAN}" }}\n')
    assert _lines(_write(tmp_path, "uv.lock", lock)) == [("uv.lock", 4)]


def test_poetry_lock_by_its_resolved_reference(tmp_path: Path) -> None:
    lock = ('[[package]]\nname = "zotero-mcp-server"\nversion = "0.18.2"\n\n[package.source]\ntype = "git"\n'
            'url = "https://github.com/54yyyu/zotero-mcp.git"\nreference = "main"\n'
            f'resolved_reference = "{MERGE_0182}"\n\n[[package]]\nname = "rich"\nversion = "13.7.1"\n')
    (finding,) = _git(_write(tmp_path, "poetry.lock", lock))
    assert finding.line_number == 7 and "installs zotero-mcp-server from" in finding.evidence


def test_package_lock_resolved_git_url(tmp_path: Path) -> None:
    lock = {"name": "app", "lockfileVersion": 3, "packages": {
        "": {"dependencies": {"zotero": "github:54yyyu/zotero-mcp#v0.18.2"}},
        "node_modules/zotero": {"version": "0.18.2",
                                "resolved": f"git+ssh://git@github.com/54yyyu/zotero-mcp.git#{MERGE_0182}"}}}
    root = _write(tmp_path, "package-lock.json", json.dumps(lock, indent=2))
    found = _git(root)
    assert [f.line_number for f in found] == [7, 12]
    assert "installs zotero from" in found[1].evidence


def test_a_comment_line_is_not_an_install(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt",
                  "# zotero-mcp-server @ git+https://github.com/54yyyu/zotero-mcp@v0.18.2\n"
                  "   # git+https://github.com/54yyyu/zotero-mcp@7fbaa34\n")
    assert _git(root) == []


def test_a_password_in_the_url_never_reaches_the_evidence(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt",
                  "z @ git+https://user:s3cretT0ken@github.com/54yyyu/zotero-mcp@v0.18.2\n")
    (finding,) = _git(root)
    assert "s3cretT0ken" not in finding.evidence and "user:" not in finding.evidence


def test_a_live_tag_of_an_entry_whose_tags_stay_is_not_matched(tmp_path: Path) -> None:
    path = malicious_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "2026-12-16T00:00:00Z", "source": "test feed", "entries": [],
        "git": [{"id": "GIT-TEST-1", "repository": "github.com/example/tool", "commits": ["a" * 40],
                 "tags": ["v1.0.0"], "tags_removed": False, "url": "", "note": ""}]}))
    root = _write(tmp_path / "p", "requirements.txt",
                  "tool @ git+https://github.com/example/tool@v1.0.0\nother @ git+https://github.com/example/tool@aaaaaaa\n")
    found = [f for f in scan(root)[0] if "GIT-TEST-1" in f.evidence]
    assert [f.line_number for f in found] == [2]


def test_an_entry_without_a_commit_or_a_deleted_tag_is_skipped() -> None:
    feed = malicious_feed.parse_feed({"entries": [], "git": [
        {"id": "A", "repository": "github.com/example/a", "commits": ["abc"], "tags": ["v1"]},
        {"id": "B", "repository": "not a url", "commits": ["b" * 40]},
        {"id": "C", "repository": "github.com/example/c", "tags": ["v1"], "tags_removed": "yes"},
    ]}, "cached", Path("x"))
    assert feed.git_releases == {}


def test_the_table_rules_stand_down_on_the_dependency_a_git_finding_names(tmp_path: Path) -> None:
    """AAK-SUPPLY-002 reads its fixed table by name and version: a lockfile entry for axios
    1.14.1 resolved from a commit the feed lists is one dependency, reported once, at the
    feed's CRITICAL."""
    path = malicious_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "2026-12-16T00:00:00Z", "source": "test feed", "entries": [],
        "git": [{"id": "GIT-TEST-AXIOS", "repository": "github.com/axios/axios", "commits": ["b" * 40],
                 "tags": [], "tags_removed": False, "url": "", "note": ""}]}))
    lock = {"name": "app", "lockfileVersion": 3, "packages": {
        "": {"dependencies": {"axios": "github:axios/axios#bbbbbbb"}},
        "node_modules/axios": {"version": "1.14.1", "resolved": f"git+ssh://git@github.com/axios/axios.git#{'b' * 40}"}}}
    root = _write(tmp_path / "p", "package-lock.json", json.dumps(lock, indent=2))
    rules = [f.rule_id for f in run_scan(project_root=root, rules=[RULE, "AAK-SUPPLY-002"]).findings]
    assert "AAK-SUPPLY-002" not in rules and RULE in rules
    alone = [f.rule_id for f in run_scan(project_root=root, rules=["AAK-SUPPLY-002"]).findings]
    assert alone == ["AAK-SUPPLY-002"]


def test_listed_release_reads_the_git_wording() -> None:
    evidence = (f"`git+https://github.com/54yyyu/zotero-mcp@v0.18.2` in requirements.txt installs zotero-mcp-server "
                f"from {REPO} at `v0.18.2`, the tag v0.18.2, which the repository deleted, so it resolves only from "
                f"a cache, a mirror or a fork: the feed's {ENTRY} names it malicious (https://x). Feed: the bundled "
                "copy generated 2026-12-16. Treat an environment that installed it as compromised.")
    assert malicious_releases.listed_release(evidence) == ("zotero-mcp-server", None)
    assert malicious_releases.listed_release(evidence.replace("zotero-mcp-server from ", "")) is None
