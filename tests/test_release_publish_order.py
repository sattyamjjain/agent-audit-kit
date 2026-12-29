"""The GitHub Release is published last, once it holds every asset.

GitHub's immutable releases take no new or replaced asset after publishing.
release.yml used to publish the release first and upload the feed bundle and the
CI templates to it from later jobs, which such a release refuses. It now drafts
the release, attaches everything to the draft, and publishes in one step. These
tests hold that order (nothing can write an asset after the publish step, and
nothing reads the public release before it) and run scripts/release_assets.py
against a stand-in `gh`, for the re-runs a real release cannot rehearse.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
SCRIPT = REPO / "scripts" / "release_assets.py"
PUBLISH_JOB = "publish-release"

#: A command that adds, replaces or deletes an asset, or creates or edits a release.
_RELEASE_WRITE = re.compile(
    r"\bgh\s+release\s+(?:upload|create|edit|delete|delete-asset)\b"
    r"|release_assets\.py\s+(?:attach|publish)\b"
    r"|\bgh\s+api\b[^\n]*(?:-X|--method)[^\n]*/releases\b"
    r"|uploads\.github\.com"
)
_RELEASE_ACTION = re.compile(r"release", re.IGNORECASE)
#: What reads the public release, which must exist by then.
_RELEASE_READ = re.compile(r"\bgh\s+release\s+(?:download|view|verify)\b")


def _jobs(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs") or {}


def _needs(job: dict[str, Any]) -> set[str]:
    needs = job.get("needs") or []
    return {needs} if isinstance(needs, str) else set(needs)


def _ancestors(name: str, jobs: dict[str, Any]) -> set[str]:
    seen: set[str] = set()
    todo = list(_needs(jobs[name]))
    while todo:
        current = todo.pop()
        if current not in seen:
            seen.add(current)
            todo.extend(_needs(jobs[current]))
    return seen


def _writes(step: dict[str, Any]) -> bool:
    run = str(step.get("run", "")).replace("\\\n", " ")
    action = str(step.get("uses", "")).partition("@")[0]
    return bool(_RELEASE_WRITE.search(run) or _RELEASE_ACTION.search(action))


def _late_writers(jobs: dict[str, Any]) -> list[str]:
    """Each step that writes to the release and could run after it is published."""
    before = _ancestors(PUBLISH_JOB, jobs)
    late = []
    for key, job in jobs.items():
        steps = list(job.get("steps") or [])
        writers = [i for i, step in enumerate(steps) if _writes(step)]
        if key == PUBLISH_JOB:
            [publish] = [i for i, step in enumerate(steps) if "release_assets.py publish" in str(step.get("run", ""))]
            writers = [i for i in writers if i > publish]
        elif key in before:
            writers = []
        late += [f"{key}: {steps[i].get('name')}" for i in writers]
    return late


# ---- the order in release.yml ------------------------------------------------------------


def test_nothing_can_write_to_the_release_after_it_is_published() -> None:
    jobs = _jobs(WORKFLOWS / "release.yml")
    assert _late_writers(jobs) == []
    writers = {key for key, job in jobs.items() if any(_writes(s) for s in job.get("steps") or [])}
    assert writers == {"github-release", "feeds-bundle-attach", "ci-templates", PUBLISH_JOB}
    assert writers - {PUBLISH_JOB} == _needs(jobs[PUBLISH_JOB])


@pytest.mark.parametrize("step", [
    {"name": "late", "run": 'gh release upload "$GITHUB_REF_NAME" x --clobber'},
    {"name": "late", "run": 'gh release \\\n  upload "$GITHUB_REF_NAME" x'},
    {"name": "late", "run": 'python3 scripts/release_assets.py attach "$RELEASE_ID" x'},
    {"name": "late", "run": 'gh api -X DELETE "repos/$GITHUB_REPOSITORY/releases/assets/1"'},
    {"name": "late", "uses": "softprops/action-gh-release@" + "0" * 40},
])
def test_the_guard_sees_a_late_asset_step(step: dict[str, Any]) -> None:
    jobs = _jobs(WORKFLOWS / "release.yml")
    # A job beside or behind the publish job, and a step behind the publish step.
    for needs in ("github-release", PUBLISH_JOB):
        assert _late_writers({**jobs, "extra": {"needs": needs, "steps": [step]}}) == ["extra: late"]
    publish = {**jobs[PUBLISH_JOB], "steps": [*jobs[PUBLISH_JOB]["steps"], step]}
    assert _late_writers({**jobs, PUBLISH_JOB: publish}) == [f"{PUBLISH_JOB}: late"]


def test_no_other_workflow_writes_to_a_release() -> None:
    others = [
        f"{path.name}: {key}"
        for path in sorted(WORKFLOWS.glob("*.yml")) if path.name != "release.yml"
        for key, job in _jobs(path).items() if any(_writes(s) for s in job.get("steps") or [])
    ]
    assert others == []


def test_every_job_that_reads_the_public_release_waits_for_it() -> None:
    jobs = _jobs(WORKFLOWS / "release.yml")
    readers = {
        key for key, job in jobs.items() if any(_RELEASE_READ.search(str(s.get("run", ""))) for s in job.get("steps") or [])
    }
    assert readers == {"homebrew-tap", "scoop-bucket", "winget", "verify-attestations"}
    for key in readers | {"metadata-sync"}:
        assert PUBLISH_JOB in _needs(jobs[key]), key


def test_no_store_job_holds_the_release_back_and_a_failed_asset_job_does() -> None:
    jobs = _jobs(WORKFLOWS / "release.yml")
    stores = {"mcp-registry", "plugin-mirror", "homebrew-tap", "scoop-bucket", "winget", "metadata-sync", "verify-attestations"}
    assert not _ancestors(PUBLISH_JOB, jobs) & stores
    # vscode-extension is waited for, for its .vsix, but its result is never read.
    assert "vscode-extension" not in _needs(jobs[PUBLISH_JOB])
    job = jobs[PUBLISH_JOB]
    # Runs after a failed asset job, to fail with the way back instead of skipping.
    assert job["if"] == "${{ !cancelled() && needs.github-release.result == 'success' }}"
    assert job["permissions"] == {"contents": "write"}
    first = job["steps"][0]
    assert first["env"] == {
        "FEEDS": "${{ needs.feeds-bundle-attach.result }}", "TEMPLATES": "${{ needs.ci-templates.result }}",
    }
    assert "::error" in first["run"] and first["run"].rstrip().endswith("exit 1")


def test_the_release_is_drafted_and_a_published_one_is_never_drafted_again() -> None:
    steps = _jobs(WORKFLOWS / "release.yml")["github-release"]["steps"]
    names = [s.get("name") for s in steps]
    create = steps[names.index("Create release")]
    assert create["with"]["draft"] is True
    assert create["if"] == "steps.existing.outputs.state != 'published'"
    assert names.index("Look for this tag's release") < names.index("Create release")


# ---- scripts/release_assets.py -----------------------------------------------------------

#: `gh` over a JSON file: the calls release_assets.py makes, and a refusal of any
#: write to a published release, as GitHub gives for an immutable one.
_FAKE_GH = '''
import hashlib, json, os, sys
from pathlib import Path
args, store = sys.argv[1:], Path(os.environ["FAKE_STORE"])
releases = json.loads(store.read_text())
with open(str(store) + ".log", "a") as log:
    log.write(" ".join(args) + "\\n")
if os.environ.get("FAKE_DOWN"):
    sys.exit("HTTP 502")
if args[:3] == ["api", "--paginate", "--slurp"]:
    print(json.dumps([releases[:1], releases[1:]]))
elif args[:3] == ["api", "-X", "PATCH"]:
    [release] = [r for r in releases if str(r["id"]) == args[3].rsplit("/", 1)[1]]
    assert args[4:] == ["-F", "draft=false", "-f", "make_latest=legacy"], args
    release.update(draft=False, immutable=True)
    store.write_text(json.dumps(releases))
elif args[0] == "api":
    found = [r for r in releases if str(r["id"]) == args[1].rsplit("/", 1)[1]]
    if not found:
        sys.exit("HTTP 404: Not Found")
    print(json.dumps(found[0]))
elif args[:2] == ["release", "upload"]:
    [release] = [r for r in releases if r["tag_name"] == args[2]]
    if not release["draft"]:
        sys.exit("HTTP 422: Cannot upload assets to an immutable release.")
    for file in args[3:args.index("--repo")]:
        digest = "sha256:" + hashlib.sha256(Path(file).read_bytes()).hexdigest()
        if os.environ.get("FAKE_CORRUPT"):
            digest = "sha256:" + "0" * 64
        release["assets"] = [a for a in release["assets"] if a["name"] != Path(file).name]
        release["assets"].append({"name": Path(file).name, "state": "uploaded", "digest": digest})
    store.write_text(json.dumps(releases))
else:
    sys.exit(f"unexpected: {args}")
'''


class _GitHub:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.store = tmp_path / "releases.json"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (tmp_path / "fake_gh.py").write_text(_FAKE_GH, encoding="utf-8")
        gh = bin_dir / "gh"
        gh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{tmp_path / "fake_gh.py"}" "$@"\n', encoding="utf-8")
        gh.chmod(0o755)
        self.path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
        self.save([])

    def save(self, releases: list[dict[str, Any]]) -> None:
        self.store.write_text(json.dumps(releases), encoding="utf-8")

    def release(self) -> dict[str, Any]:
        return json.loads(self.store.read_text(encoding="utf-8"))[0]

    def log(self) -> str:
        path = Path(f"{self.store}.log")
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def file(self, name: str, content: str) -> str:
        (self.root / name).write_text(content, encoding="utf-8")
        return str(self.root / name)

    def run(self, *args: str, **env: str) -> tuple[int, str, dict[str, str]]:
        output = self.root / "output"
        output.write_text("", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60,
            env={
                **os.environ, "PATH": self.path, "FAKE_STORE": str(self.store), "GITHUB_REPOSITORY": "o/r",
                "GITHUB_REF_NAME": "v1.2.3", "GITHUB_OUTPUT": str(output), "AAK_RELEASE_READ_PAUSE": "0",
                "GITHUB_STEP_SUMMARY": str(self.root / "summary"), **env,
            },
        )
        lines = output.read_text(encoding="utf-8").splitlines()
        return result.returncode, result.stdout + result.stderr, dict(line.split("=", 1) for line in lines)


@pytest.fixture
def github(tmp_path: Path) -> _GitHub:
    if sys.platform == "win32":
        pytest.skip("the stand-in gh is a shell script")
    return _GitHub(tmp_path)


def _draft(**changes: Any) -> dict[str, Any]:
    return {"id": 7, "tag_name": "v1.2.3", "draft": True, "assets": [], **changes}


def test_state_finds_a_draft_and_refuses_two_releases(github: _GitHub) -> None:
    other = _draft(id=1, tag_name="v1.2.2", draft=False)
    github.save([other])
    assert github.run("state")[::2] == (0, {"state": "none", "id": ""})
    github.save([other, _draft()])
    assert github.run("state")[::2] == (0, {"state": "draft", "id": "7"})
    github.save([other, _draft(draft=False)])
    assert github.run("state")[::2] == (0, {"state": "published", "id": "7"})
    github.save([_draft(draft=False), _draft(id=8)])
    code, out, _ = github.run("state")
    assert code == 1 and "2 releases (7, 8)" in out
    # An API failure is not "no release", which would create a second one.
    code, out, outputs = github.run("state", FAKE_DOWN="1")
    assert code == 1 and "HTTP 502" in out and not outputs


def test_a_draft_is_filled_published_and_safe_to_run_again(github: _GitHub) -> None:
    github.save([_draft()])
    one, two = github.file("one.txt", "1"), github.file("two.txt", "2")
    code, out, first = github.run("attach", "7", one)
    assert code == 0, out
    assert json.loads(first["assets"]) == {"one.txt": hashlib.sha256(b"1").hexdigest()}
    second = github.run("attach", "7", two)[2]
    code, out, _ = github.run("publish", "7", first["assets"], second["assets"])
    assert code == 0 and "published with 2 assets (immutable: yes)" in out, out
    assert github.release()["draft"] is False
    written = github.log().count("release upload"), github.log().count("PATCH")
    # The same steps again: they check, and write nothing.
    assert github.run("attach", "7", one)[0] == 0
    code, out, _ = github.run("publish", "7", first["assets"], second["assets"])
    assert code == 0 and "already published" in out
    assert (github.log().count("release upload"), github.log().count("PATCH")) == written == (2, 1)


def test_a_draft_takes_a_changed_file_and_a_published_release_refuses_it(github: _GitHub) -> None:
    github.save([_draft()])
    github.run("attach", "7", github.file("one.txt", "1"))
    code, _, changed = github.run("attach", "7", github.file("one.txt", "changed"))
    assert code == 0 and json.loads(changed["assets"])["one.txt"] == hashlib.sha256(b"changed").hexdigest()
    github.save([{**github.release(), "draft": False}])
    for name, content in (("one.txt", "again"), ("new.txt", "n")):
        code, out, outputs = github.run("attach", "7", github.file(name, content))
        assert code == 1 and "its assets cannot change" in out and name in out and not outputs
    assert github.log().count("release upload") == 2


def test_an_upload_github_stored_differently_fails(github: _GitHub) -> None:
    github.save([_draft()])
    code, out, outputs = github.run("attach", "7", github.file("one.txt", "1"), FAKE_CORRUPT="1")
    assert code == 1 and "does not hold what was uploaded" in out and not outputs


@pytest.mark.parametrize(("assets", "manifests", "message"), [
    ([], ['{"a":"11"}'], "a is missing"),
    ([("a", "22")], ['{"a":"11"}'], "expected sha256:11"),
    ([("a", "11"), ("b", "22")], ['{"a":"11"}'], "b was attached by no job"),
    ([("a", "11")], ['{"a":"11"}', ""], "listed none"),
    ([("a", "11")], ['{"a":"11"}', '{"a":"11"}'], "another job listed too"),
])
def test_a_draft_that_is_not_what_the_jobs_attached_is_not_published(
    github: _GitHub, assets: list[tuple[str, str]], manifests: list[str], message: str,
) -> None:
    stored = [{"name": name, "state": "uploaded", "digest": f"sha256:{digest}"} for name, digest in assets]
    github.save([_draft(assets=stored)])
    code, out, _ = github.run("publish", "7", *manifests)
    assert code == 1 and message in out, out
    assert github.release()["draft"] is True and "PATCH" not in github.log()


def test_a_deleted_draft_or_another_tags_release_stops_the_step(github: _GitHub) -> None:
    code, out, _ = github.run("attach", "7", github.file("one.txt", "1"))
    assert code == 1 and "404" in out
    github.save([_draft(tag_name="v9.9.9")])
    code, out, _ = github.run("publish", "7", '{"a":"11"}')
    assert code == 1 and "is for v9.9.9" in out
