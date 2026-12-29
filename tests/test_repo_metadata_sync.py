"""scripts/sync_repo_metadata.py regression fence."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "sync_repo_metadata.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("sync_repo_metadata", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["sync_repo_metadata"] = module
    spec.loader.exec_module(module)
    return module


def test_readme_pins_match_pyproject_version() -> None:
    module = _load_module()
    version = module._read_version()
    target = f"sattyamjjain/agent-audit-kit@v{version}"
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    pins = re.findall(r"sattyamjjain/agent-audit-kit@v\d+\.\d+\.\d+", readme)
    assert pins, "README must contain at least one action pin"
    for pin in pins:
        assert pin == target, (
            f"README pin {pin!r} drifts from pyproject {target!r}. "
            "Run `python scripts/sync_repo_metadata.py --write`."
        )


def test_example_pins_are_under_the_sync() -> None:
    """The copy-paste examples sat at v0.3.34 / v0.2.0 because nothing rewrote them."""
    module = _load_module()
    version = module._read_version()
    covered = set(module._iter_docs())
    for example in module.EXAMPLE_FILES:
        assert example.is_file(), f"{example} is in EXAMPLE_FILES but does not exist"
        assert example in covered, f"{example} is listed but not rewritten by --write"
        text = example.read_text(encoding="utf-8")
        pins = re.findall(r"sattyamjjain/agent-audit-kit@v(\d+\.\d+\.\d+)", text)
        revs = re.findall(
            r"repo:\s*https://github\.com/sattyamjjain/agent-audit-kit\s*\n\s*rev:\s*v(\d+\.\d+\.\d+)",
            text,
        )
        # The GitLab template pins its image through a variable and its include
        # through the raw URL's tag; it sat on 0.3.0 while neither was synced.
        gitlab = re.findall(r'AAK_VERSION:\s*"(\d+\.\d+\.\d+)"', text)
        raw_tags = re.findall(
            r"raw\.githubusercontent\.com/sattyamjjain/agent-audit-kit/v(\d+\.\d+\.\d+)/ci/gitlab/",
            text,
        )
        # The MCP Registry entry pins the release as its image tag and in its `version` fields.
        images = re.findall(r"ghcr\.io/sattyamjjain/agent-audit-kit:(\d+\.\d+\.\d+)", text)
        registry = re.findall(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"', text) if example.name == "server.json" else []
        # The MegaLinter plugin installs the release from PyPI.
        required = re.findall(r"agent-audit-kit==(\d+\.\d+\.\d+)", text)
        found_pins = (*pins, *revs, *gitlab, *raw_tags, *images, *registry, *required)
        assert found_pins, f"{example} pins no release, so it does not belong in EXAMPLE_FILES"
        for found in found_pins:
            assert found == version, (
                f"{example.relative_to(REPO_ROOT)} pins v{found}, pyproject is v{version}. "
                "Run `python scripts/sync_repo_metadata.py --write`."
            )


def test_description_string_carries_every_derived_count() -> None:
    """The canonical description states counts that are all substituted from code.

    It used to assert the version and the literal "AgentAuditKit" too. Both were
    properties of a *second*, competing description string that this module
    composed itself — see the next test. The canonical one, the template in
    `.github/repo-metadata.yml` that the release gate actually enforces and that
    github.com actually serves, carries no version, so asserting one only pinned
    the wrong string in place.
    """
    from agent_audit_kit.models import Category
    from agent_audit_kit.output.frameworks import FRAMEWORK_COUNT

    module = _load_module()
    desc = module._description_string()
    assert str(module._read_rule_count()) in desc
    assert str(len(list(Category))) in desc
    assert str(FRAMEWORK_COUNT) in desc
    assert "MCP" in desc


def test_the_writer_and_the_checker_agree_on_the_description() -> None:
    """One canonical string, or the automation fights its own gate.

    `sync-repo-metadata.yml` WRITES `sync_repo_metadata._description_string()`.
    `description-liveness` in release.yml CHECKS against
    `render_repo_metadata.render()`. Until 2026-09-01 those produced different
    text, so a successful write would have set a description the very next
    release rejected. It never surfaced only because the write step has never
    run — it needs a METADATA_SYNC_TOKEN that does not exist. Two latent bugs
    cancelling out is not the same as either one being fixed, and the day a
    token is added is the day they stop cancelling.
    """
    import importlib.util
    import sys as _sys

    spec = importlib.util.spec_from_file_location(
        "render_repo_metadata", REPO_ROOT / "scripts" / "render_repo_metadata.py"
    )
    assert spec is not None and spec.loader is not None
    render_mod = importlib.util.module_from_spec(spec)
    _sys.modules["render_repo_metadata"] = render_mod
    spec.loader.exec_module(render_mod)

    module = _load_module()
    assert module._description_string() == render_mod.render(), (
        "the description that gets written and the one that gets checked have "
        "drifted apart again"
    )


def test_check_mode_passes_on_clean_tree() -> None:
    # Check only. This test used to run --write on the repository first, which
    # rewrote a stale pin or date mid-suite and then passed, so drift on `main`
    # (docs pinned to 0.7.12 after 0.7.13 shipped, 20 Dec 2026) never failed CI.
    module = _load_module()
    rc = module.main(["--check"])
    assert rc == 0, "Run `python scripts/sync_repo_metadata.py --write` and commit."


def test_pre_commit_rev_pin_matches_version() -> None:
    """README pre-commit example must use the live pyproject version."""
    module = _load_module()
    version = module._read_version()
    target_rev = f"v{version}"
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    matches = re.findall(
        r"repo:\s*https://github\.com/sattyamjjain/agent-audit-kit\s*\n\s*rev:\s*(v\d+\.\d+\.\d+)",
        readme,
    )
    assert matches, "README must contain at least one pre-commit rev pin"
    for rev in matches:
        assert rev == target_rev, (
            f"README pre-commit rev pin {rev!r} drifts from "
            f"pyproject {target_rev!r}. "
            "Run `python scripts/sync_repo_metadata.py --write`."
        )


def test_history_files_are_not_rewritten() -> None:
    # release-notes-vX.Y.Z.md should be left alone even though it
    # contains a pin, because it documents the release that shipped at
    # that version.
    module = _load_module()
    hist_files = list((REPO_ROOT / "docs" / "launch").glob("release-notes-v*.md"))
    if not hist_files:
        pytest.skip("no release-notes-vX.Y.Z.md to guard")
    iter_docs = module._iter_docs()
    for hist in hist_files:
        assert hist not in iter_docs


# ---------------------------------------------------------------------------
# scripts/sync_scanner_count.py — README "<!-- scanner-count -->" anchor
# must match the actual filesystem detector count. Mirrors the
# rule-count guard above; added in v0.3.11 after the README's "28
# scanner modules" prose drifted past 50 detectors.
# ---------------------------------------------------------------------------


def _load_scanner_sync():
    spec = importlib.util.spec_from_file_location(
        "sync_scanner_count",
        REPO_ROOT / "scripts" / "sync_scanner_count.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["sync_scanner_count"] = module
    spec.loader.exec_module(module)
    return module


def test_scanner_count_matches_registry() -> None:
    """README anchor + SCANNER_COUNT constant must equal the live registry.

    `count_scanners()` is `len(engine.scanner_manifest())`, the scanners the
    engine actually registers and runs, not a count of files in
    agent_audit_kit/scanners/. So this catches a registered module that stops
    importing (the engine skips it silently outside `strict_loading`), but not a
    module that was never added to `_OPTIONAL_SCANNERS`: both sides would agree
    on the smaller number. That case is `check_counts.py`'s `scanners.json`
    arithmetic (`count + unregistered_shims == non-private files`).
    """
    sync = _load_scanner_sync()
    actual = sync.count_scanners()
    assert actual > 0

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    anchor_match = re.search(
        r"<!--\s*scanner-count:total\s*-->(\d+)<!--\s*/scanner-count\s*-->",
        readme,
    )
    assert anchor_match, (
        "README is missing the <!-- scanner-count:total -->NN<!-- /scanner-count --> anchor. "
        "Run `python scripts/sync_scanner_count.py` and commit the result."
    )
    assert int(anchor_match.group(1)) == actual, (
        f"README scanner-count anchor reports {anchor_match.group(1)}, "
        f"the registry has {actual} scanner(s). "
        "Run `python scripts/sync_scanner_count.py` and commit."
    )

    from agent_audit_kit import SCANNER_COUNT
    assert SCANNER_COUNT == actual, (
        f"agent_audit_kit.SCANNER_COUNT = {SCANNER_COUNT}, "
        f"the registry has {actual}. "
        "Run `python scripts/sync_scanner_count.py` and commit."
    )


def test_scanner_count_check_mode_passes_on_clean_tree() -> None:
    # Check only, for the reason test_check_mode_passes_on_clean_tree gives.
    sync = _load_scanner_sync()
    rc = sync.main(["--check"])
    assert rc == 0, "Run `python scripts/sync_scanner_count.py` and commit."


# ---------------------------------------------------------------------------
# v0.3.23 per-category anchor regression (#README sync drift fix)
# The "What It Scans" table was undercount by 81 rules at v0.3.22 ship
# time because each category cell was bare text, not an anchor. As of
# v0.3.23 every cell carries a `<!-- category-count:CATEGORY_NAME -->`
# anchor that `sync_rule_count.py` rewrites in lockstep with the registry.
# ---------------------------------------------------------------------------


def test_readme_per_category_anchors_match_registry() -> None:
    """Every `<!-- category-count:NAME -->` anchor in README must match
    the live `len([r for r in RULES if r.category.name == NAME])`."""
    from collections import Counter
    from agent_audit_kit.rules.builtin import RULES

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    # `[A-Z0-9_]+` — digits are load-bearing so `A2A_PROTOCOL` is matched.
    pattern = re.compile(
        r"<!--\s*category-count:([A-Z0-9_]+)\s*-->(\d+)<!--\s*/category-count\s*-->",
    )
    matches = pattern.findall(readme)
    assert matches, (
        "README has no `<!-- category-count:NAME -->NN<!-- /category-count -->` "
        "anchors. Run `python scripts/sync_rule_count.py` after re-adding the "
        '"What It Scans" table or accept the v0.3.23 schema.'
    )
    live_counts = Counter(r.category.name for r in RULES.values())
    for cat_name, claimed_str in matches:
        claimed = int(claimed_str)
        actual = live_counts.get(cat_name, 0)
        assert claimed == actual, (
            f"README category-count anchor for `{cat_name}` reports "
            f"{claimed}, registry has {actual}. "
            "Run `python scripts/sync_rule_count.py` and commit."
        )
    # Completeness: every category the registry knows about is anchored somewhere,
    # and the anchored categories account for the whole registry.
    #
    # This used to sum every anchor occurrence and compare that to RULE_COUNT, which
    # only worked while each category appeared exactly once. It does not any more:
    # the comparison table's "A2A protocol scanning | 13 rules" row was hand-written
    # and unguarded, and anchoring it put a second A2A_PROTOCOL anchor in the file.
    # Summing occurrences read that as 13 extra rules. Counting distinct categories
    # asserts the property that was actually intended — no category is missing — and
    # says so directly rather than inferring it from an arithmetic coincidence.
    anchored = {name: int(value) for name, value in matches}
    missing = sorted(set(live_counts) - set(anchored))
    assert not missing, (
        f"README anchors no count for categor(y/ies) {missing}; the What It Scans "
        "table is incomplete. Run `python scripts/sync_rule_count.py`."
    )
    anchor_sum = sum(anchored.values())
    assert anchor_sum == sum(live_counts.values()), (
        f"Per-category anchors sum to {anchor_sum} but live registry has "
        f"{sum(live_counts.values())}. Run `python scripts/sync_rule_count.py`."
    )

    # A category stated in two places must state the same number in both. The
    # per-anchor loop above already compares each to the registry, so this only
    # fails if that loop is ever relaxed — cheap insurance on a file where the
    # same figure now genuinely appears twice.
    from collections import defaultdict

    seen: dict[str, set[str]] = defaultdict(set)
    for name, value in matches:
        seen[name].add(value)
    disagreeing = {k: sorted(v) for k, v in seen.items() if len(v) > 1}
    assert not disagreeing, (
        f"README states two different counts for the same categor(y/ies): {disagreeing}"
    )


# ---------------------------------------------------------------------------
# Dated artifacts keep the version they documented
# ---------------------------------------------------------------------------


def test_frozen_docs_are_excluded_from_the_version_rewrite() -> None:
    """The module docstring's principle, implemented for more than one filename.

    `sync_repo_metadata.py` has always said historical artifacts "should pin the
    version they documented", but enforced it only for `release-notes-v*.md`. So
    every release silently rewrote `@vX.Y.Z` inside dated launch collateral and
    preset docs — editing a published social thread to quote a version it never
    quoted. `scripts/check_counts.py` already treats those same paths as frozen,
    so the two guards disagreed about what "frozen" meant.
    """
    from pathlib import Path

    from scripts.sync_repo_metadata import _is_frozen, _iter_docs

    frozen = [
        Path("docs/launch/x-thread.md"),
        Path("docs/launch/release-notes-v0.3.1.md"),
        Path("docs/presets/mcp-ox-2026-04.md"),
        Path("docs/changelog/archive/CHANGELOG.md"),
    ]
    for path in frozen:
        assert _is_frozen(path), f"{path} must keep the version it documented"

    live = [
        Path("docs/ci-cd.md"),
        Path("docs/getting-started.md"),
        Path("docs/index.md"),
    ]
    for path in live:
        assert not _is_frozen(path), f"{path} is live docs and must track the release"

    # And the selector actually applies it, rather than the predicate being unused.
    selected = {p.as_posix() for p in _iter_docs()}
    assert not any("docs/launch/" in p for p in selected)
    assert not any("docs/presets/" in p for p in selected)


# ---------------------------------------------------------------------------
# The scripts must run in a job that has not installed the package
# ---------------------------------------------------------------------------


def test_render_runs_without_the_package_installed() -> None:
    """`python scripts/x.py` puts *scripts/* on sys.path, not the repo root.

    So `from agent_audit_kit import RULE_COUNT` fails in any CI job that has not
    pip-installed the package — which is most of them. release.yml works around it
    with `PYTHONPATH=.` and a comment saying the omission "is why a stale
    description survived three release cycles undetected". sync-repo-metadata.yml
    had no such workaround, so the moment `sync_repo_metadata --description`
    started delegating to this module (2026-09-01) that job began dying with
    ModuleNotFoundError — it failed the v0.3.91 release run.

    The subprocess drops exactly one entry — the repo root, which is how an
    editable install makes the package importable — and keeps site-packages, so
    the package's own dependencies still resolve. `python -S` was the first
    attempt and was wrong: it removes every third-party package too, so the test
    passed locally and failed in CI for a reason that had nothing to do with what
    it was checking.
    """
    import subprocess
    import sys as _sys

    driver = (
        "import runpy, sys;"
        "root = sys.argv.pop(1);"
        "sys.path[:] = [p for p in sys.path if p and p.rstrip('/') != root];"
        "runpy.run_path(sys.argv.pop(1), run_name='__main__')"
    )
    for script, extra in (
        ("scripts/render_repo_metadata.py", []),
        ("scripts/sync_repo_metadata.py", ["--description"]),
    ):
        out = subprocess.run(
            [_sys.executable, "-c", driver, str(REPO_ROOT), script, *extra],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
        )
        assert out.returncode == 0, (
            f"{script} failed with the repo root off sys.path:\n{out.stderr}"
        )
        assert "rules across" in out.stdout, out.stdout


# ---------------------------------------------------------------------------
# Docker image pins. docs/gitlab-ci.md pinned `ghcr.io/...:0.2.0` from the
# release it was written for until 0.6.9, because the sync rewrote only the
# `@vX.Y.Z` Action pins and the pre-commit `rev:`; an image tag was nobody's.
# ---------------------------------------------------------------------------

_IMAGE_PIN = re.compile(r"ghcr\.io/sattyamjjain/agent-audit-kit:(\d+\.\d+\.\d+)")


def test_docker_image_pins_in_the_docs_match_the_version() -> None:
    module = _load_module()
    version = module._read_version()
    pins = [
        (doc.relative_to(REPO_ROOT), tag)
        for doc in module._iter_docs()
        for tag in _IMAGE_PIN.findall(doc.read_text(encoding="utf-8"))
    ]
    assert pins, "no pinned image in the docs; the guard would be vacuous"
    assert [p for p in pins if p[1] != version] == []


def test_the_writer_moves_a_version_tag_and_leaves_the_rest(tmp_path: Path) -> None:
    module = _load_module()
    doc = tmp_path / "gitlab.md"
    doc.write_text(
        "image: ghcr.io/sattyamjjain/agent-audit-kit:0.2.0\n"
        "docker run ghcr.io/sattyamjjain/agent-audit-kit scan .\n"
        "ghcr.io/sattyamjjain/agent-audit-kit:latest and :<tag>\n",
        encoding="utf-8",
    )
    changed, _ = module._rewrite(doc, "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
    assert changed
    assert doc.read_text(encoding="utf-8") == (
        "image: ghcr.io/sattyamjjain/agent-audit-kit:9.9.9\n"
        "docker run ghcr.io/sattyamjjain/agent-audit-kit scan .\n"
        "ghcr.io/sattyamjjain/agent-audit-kit:latest and :<tag>\n"
    )


def test_the_checker_reports_a_stale_image_tag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _load_module()
    doc = tmp_path / "gitlab.md"
    doc.write_text("image: ghcr.io/sattyamjjain/agent-audit-kit:0.2.0\n", encoding="utf-8")
    monkeypatch.setattr(module, "_iter_docs", lambda: [doc])
    assert module._check("sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9") == [doc]


# ---------------------------------------------------------------------------
# Pinned `uvx` runs. The quick start runs `uvx agent-audit-kit` unpinned; the
# getting-started page shows the pinned form a CI job should use, and that pin
# moves with each release as the image tag does.
# ---------------------------------------------------------------------------

_UVX_PIN = re.compile(r"uvx agent-audit-kit@(\d+\.\d+\.\d+)")


def test_uvx_pins_in_the_docs_match_the_version() -> None:
    module = _load_module()
    version = module._read_version()
    pins = [
        (doc.relative_to(REPO_ROOT), tag)
        for doc in module._iter_docs()
        for tag in _UVX_PIN.findall(doc.read_text(encoding="utf-8"))
    ]
    assert pins, "no pinned uvx run in the docs; the guard would be vacuous"
    assert [p for p in pins if p[1] != version] == []


def test_the_writer_moves_a_uvx_pin_and_leaves_the_unpinned_run(tmp_path: Path) -> None:
    module = _load_module()
    doc = tmp_path / "start.md"
    doc.write_text("uvx agent-audit-kit scan .\nuvx agent-audit-kit@0.2.0 scan .\n", encoding="utf-8")
    changed, _ = module._rewrite(doc, "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
    assert changed
    assert doc.read_text(encoding="utf-8") == "uvx agent-audit-kit scan .\nuvx agent-audit-kit@9.9.9 scan .\n"


def test_the_checker_reports_a_stale_uvx_pin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _load_module()
    doc = tmp_path / "start.md"
    doc.write_text("uvx agent-audit-kit@9.9.90 scan .\n", encoding="utf-8")
    monkeypatch.setattr(module, "_iter_docs", lambda: [doc])
    assert module._check("sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9") == [doc]
    doc.write_text("uvx agent-audit-kit@9.9.9 scan .\nuvx agent-audit-kit scan .\n", encoding="utf-8")
    assert module._check("sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9") == []


# ---------------------------------------------------------------------------
# Editor extension versions (`EDITOR_VERSION_FIELDS`): the release PR's --write
# moves the VS Code and Zed manifests to the release, and nothing else in them.
# ---------------------------------------------------------------------------


def _editor_copies(module, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The manifests copied under tmp_path, with the sync pointed at the copies: one
    entry per field, so the VS Code lockfile, which states the version twice, twice."""
    fields = []
    for path, pattern in module.EDITOR_VERSION_FIELDS:
        copy = tmp_path / path.relative_to(REPO_ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        fields.append((copy, pattern))
    monkeypatch.setattr(module, "EDITOR_VERSION_FIELDS", tuple(fields))
    return [copy for copy, _ in fields]


def test_the_writer_moves_each_editor_version_and_leaves_the_dependencies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    module = _load_module()
    copies = _editor_copies(module, tmp_path, monkeypatch)
    before = {p: p.read_text(encoding="utf-8") for p in copies}
    assert module._editor_drift("9.9.9") != []
    assert module._rewrite_editor_versions("9.9.9") == copies
    assert module._editor_drift("9.9.9") == []
    assert module._rewrite_editor_versions("9.9.9") == []  # a second run changes nothing

    package, npm_lock, npm_lock_root, manifest, cargo, lock = copies
    assert npm_lock == npm_lock_root
    data = json.loads(package.read_text(encoding="utf-8"))
    assert data["version"] == "9.9.9"
    assert data["engines"] == json.loads(before[package])["engines"]
    assert data["dependencies"] == json.loads(before[package])["dependencies"]
    locked = json.loads(npm_lock.read_text(encoding="utf-8"))
    assert locked["version"] == locked["packages"][""]["version"] == "9.9.9"
    assert locked["packages"]["node_modules/vscode-languageclient"] == (
        json.loads(before[npm_lock])["packages"]["node_modules/vscode-languageclient"]
    )
    for path in dict.fromkeys(copies):
        # Exactly the version lines changed in each file, one per field.
        old, new = before[path].splitlines(), path.read_text(encoding="utf-8").splitlines()
        changed = [(a, b) for a, b in zip(old, new) if a != b]
        assert len(old) == len(new) and len(changed) == copies.count(path), (path.name, changed)
        assert all("9.9.9" in b and "version" in b for _, b in changed), (path.name, changed)
    assert 'zed_extension_api = "' in cargo.read_text(encoding="utf-8")
    assert 'name = "zed_extension_api"' in lock.read_text(encoding="utf-8")


def test_the_checker_names_a_missing_editor_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _load_module()
    copies = _editor_copies(module, tmp_path, monkeypatch)
    copies[5].unlink()
    copies[3].write_text("id = \"x\"\n", encoding="utf-8")
    drift = module._editor_drift(module._read_version())
    assert drift == [f"{copies[3]} has no version field where this script looks for one", f"{copies[5]} is missing"]


# ---------------------------------------------------------------------------
# The CI templates under ci/ (GitLab, Azure Pipelines, Jenkins, Bitbucket,
# CircleCI, Tekton). Every file there pins the release in one of the forms the
# script moves, so a release cut that runs `--write` leaves none behind.
# ---------------------------------------------------------------------------


def test_every_ci_template_is_under_the_sync() -> None:
    module = _load_module()
    covered = set(module._iter_docs())
    templates = sorted(p for p in (REPO_ROOT / "ci").rglob("*") if p.is_file())
    assert len(templates) >= 6
    assert [p for p in templates if p not in covered] == []
    assert not module._check(f"sattyamjjain/agent-audit-kit@v{module._read_version()}", module._read_version())


def test_a_release_bump_moves_every_pin_in_every_ci_template(tmp_path: Path) -> None:
    module = _load_module()
    version = module._read_version()
    for template in sorted(p for p in (REPO_ROOT / "ci").rglob("*") if p.is_file()):
        copy = tmp_path / template.relative_to(REPO_ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(template.read_text(encoding="utf-8"), encoding="utf-8")
        assert module._drifts(copy.read_text(encoding="utf-8"), "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
        wrote, count = module._rewrite(copy, "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
        text = copy.read_text(encoding="utf-8")
        assert wrote and count >= 1, template.name
        assert version not in text, f"{template.name} keeps {version} after the bump"
        assert not module._drifts(text, "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")


def test_the_azure_repository_ref_moves_and_another_repositorys_does_not(tmp_path: Path) -> None:
    module = _load_module()
    doc = tmp_path / "azure.md"
    doc.write_text(
        "      name: sattyamjjain/agent-audit-kit\n      ref: refs/tags/v0.2.0\n"
        "      name: someone/else\n      ref: refs/tags/v0.2.0\n",
        encoding="utf-8",
    )
    assert module._drifts(doc.read_text(encoding="utf-8"), "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
    module._rewrite(doc, "sattyamjjain/agent-audit-kit@v9.9.9", "9.9.9")
    assert doc.read_text(encoding="utf-8") == (
        "      name: sattyamjjain/agent-audit-kit\n      ref: refs/tags/v9.9.9\n"
        "      name: someone/else\n      ref: refs/tags/v0.2.0\n"
    )
