"""docs/RELEASING.md names the jobs a tag push starts, as release.yml names them,
and what it says about the jobs that publish beyond PyPI holds in release.yml.

It said "Watch the 5 release jobs" and named five while release.yml ran ten, so
the test suite, the three liveness and latency jobs and the metadata sync were
never on the list a release watcher reads (#1060).

The MCP Registry, plugin mirror and VS Code extension jobs publish after PyPI and
gate nothing, and so do the Homebrew tap, Scoop bucket and winget jobs, after the
GitHub Release. The doc promises that none of them can hold back PyPI, the image
or the signed bundle, that the GitHub Release is drafted whatever the extension
job did, that a job whose owner setup is missing skips with a notice instead of
failing, and it lists each secret, variable and environment the owner sets. The
tests below hold release.yml to those promises, and to the house rules for the
tools those jobs download: one pinned `mcp-publisher`, verified before it is
unpacked, and `vsce`/`ovsx` as exact devDependencies run without a fetch.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_YML = REPO_ROOT / ".github" / "workflows" / "release.yml"
AGENT_PLUGIN_YML = REPO_ROOT / ".github" / "workflows" / "agent-plugin.yml"
RELEASING_MD = REPO_ROOT / "docs" / "RELEASING.md"
EXTENSION_PACKAGE = REPO_ROOT / "vscode-extension" / "package.json"

#: The package-manager jobs (docs/RELEASING.md section 8): each skips through its
#: first step when the owner's setup is missing.
CHANNEL_JOBS = ("homebrew-tap", "scoop-bucket", "winget")
#: The jobs that publish beyond PyPI and GHCR, and gate nothing.
PUBLISHING_BEYOND_PYPI = ("mcp-registry", "plugin-mirror", "vscode-extension", *CHANNEL_JOBS)
#: The jobs that push, each to its own repository with its own credential, and
#: what the one checkout in each that keeps it names: (repository, key, value).
PUSHING_CHECKOUTS = {
    "plugin-mirror": ("sattyamjjain/agent-audit-kit-plugin", "ssh-key", "${{ secrets.PLUGIN_REPO_DEPLOY_KEY }}"),
    "homebrew-tap": ("sattyamjjain/homebrew-tap", "token", "${{ secrets.HOMEBREW_TAP_TOKEN }}"),
    "scoop-bucket": ("sattyamjjain/scoop-bucket", "token", "${{ secrets.SCOOP_BUCKET_TOKEN }}"),
}
#: The jobs whose output is the release itself; nothing above may hold them back.
PUBLISH_JOBS = ("pypi", "build", "bundle-and-sign")
#: The gates every publishing job sits behind (D3, R26).
GATES = {"test", "cve-response-gate", "bundled-feeds"}


def _jobs() -> dict[str, Any]:
    return yaml.safe_load(RELEASE_YML.read_text(encoding="utf-8"))["jobs"]


def _job_names() -> list[str]:
    return [str(job.get("name") or key) for key, job in _jobs().items()]


def _prose() -> str:
    """The doc with each line break folded to a space, so a name wrapped across
    two lines still reads as one."""
    return re.sub(r"\s+", " ", RELEASING_MD.read_text(encoding="utf-8"))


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


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def test_the_doc_states_how_many_release_jobs_there_are() -> None:
    counts = re.findall(r"Watch the (\d+) release jobs", _prose())
    assert counts == [str(len(_job_names()))], counts


def test_the_doc_names_every_release_job() -> None:
    prose = _prose()
    missing = [name for name in _job_names() if name not in prose]
    assert not missing, f"docs/RELEASING.md does not name these release.yml jobs: {missing}"


# ---- the jobs that publish beyond PyPI ---------------------------------------------------


def test_no_publish_job_waits_for_a_job_that_publishes_beyond_pypi() -> None:
    jobs = _jobs()
    for name in PUBLISH_JOBS:
        held = _ancestors(name, jobs) & set(PUBLISHING_BEYOND_PYPI)
        assert not held, f"{name} waits for {sorted(held)}"


def test_each_job_that_publishes_beyond_pypi_sits_behind_the_gates_and_pypi() -> None:
    jobs = _jobs()
    for name in PUBLISHING_BEYOND_PYPI:
        ancestors = _ancestors(name, jobs)
        assert GATES <= ancestors and "pypi" in ancestors, (name, sorted(ancestors))


def test_the_github_release_is_drafted_whatever_the_extension_job_did() -> None:
    jobs = _jobs()
    release = jobs["github-release"]
    assert "vscode-extension" in _needs(release)
    condition = release["if"]
    assert "!cancelled()" in condition
    for name in PUBLISH_JOBS:
        assert f"needs.{name}.result == 'success'" in condition
    assert "needs.vscode-extension.result" not in condition
    # The implicit success() of a job behind publish-release reads every job
    # behind it too, the extension job included, so the sync says what it waits for.
    assert jobs["metadata-sync"]["if"] == "${{ !cancelled() && needs.publish-release.result == 'success' }}"


def test_the_feed_bundle_is_attached_whatever_the_extension_job_did() -> None:
    """Without its own `if:`, a failed vscode-extension skipped the attach job
    through github-release, and the release shipped without its feed bundle."""
    jobs = _jobs()
    assert jobs["feeds-bundle-attach"]["if"] == (
        "${{ !cancelled() && needs.feeds-bundle.result == 'success' && needs.github-release.result == 'success' }}"
    )
    # Every job behind the draft or the published release says what it waits for,
    # for the same reason.
    for waited, expected in (
        ("github-release", {"feeds-bundle-attach", "ci-templates", "publish-release"}),
        ("publish-release", {"metadata-sync", "verify-attestations", *CHANNEL_JOBS}),
    ):
        behind = {key for key, job in jobs.items() if waited in _needs(job)}
        assert behind == expected, waited
        for key in behind:
            condition = str(jobs[key].get("if", ""))
            assert condition.startswith("${{ !cancelled() &&") and f"needs.{waited}.result == 'success'" in condition, key


def test_the_release_attaches_the_vsix_and_the_codex_zip() -> None:
    steps = _steps(_jobs()["github-release"])
    download = [s for s in steps if (s.get("with") or {}).get("name") == "vscode-extension"]
    assert len(download) == 1 and download[0]["if"] == "needs.vscode-extension.outputs.vsix != ''"
    runs = " ".join(" ".join(str(s.get("run", "")).split()) for s in steps)
    assert "scripts/build_plugin_dist.py" in runs and "--target codex-directory --zip" in runs
    [create] = [s for s in steps if s.get("name") == "Create release"]
    files = create["with"]["files"].split()
    assert "vsix/*.vsix" in files and "agent-audit-kit-codex-*.zip" in files


def test_a_job_whose_owner_setup_is_missing_skips_with_a_notice() -> None:
    jobs = _jobs()
    mirror = _steps(jobs["plugin-mirror"])
    gate = mirror[0]
    assert gate["id"] == "key" and "PLUGIN_REPO_DEPLOY_KEY" in jobs["plugin-mirror"]["env"]["HAS_DEPLOY_KEY"]
    assert "::notice" in gate["run"] and "GITHUB_STEP_SUMMARY" in gate["run"]
    for step in mirror[1:]:
        assert step.get("if") == "steps.key.outputs.configured == 'true'", step
    publishing = [s for s in _steps(jobs["vscode-extension"]) if re.search(r"\b(vsce|ovsx) publish\b", str(s.get("run", "")))]
    assert len(publishing) == 2
    for step in publishing:
        run = step["run"]
        skip = run.index("::notice")
        assert "GITHUB_STEP_SUMMARY" in run[skip:] and "exit 0" in run[skip:], step["name"]
    for name in CHANNEL_JOBS:
        job = jobs[name]
        gate, *rest = _steps(job)
        assert gate["id"] == "token", name
        assert all(word in gate["run"] for word in ("::notice", "GITHUB_STEP_SUMMARY", "exit 0")), name
        assert rest and all(step.get("if") == "steps.token.outputs.configured == 'true'" for step in rest), name
        assert re.fullmatch(r"\$\{\{ secrets\.[A-Z_]+ != '' \}\}", job["env"]["HAS_TOKEN"]), name


def test_the_doc_names_every_secret_variable_and_environment_the_release_reads() -> None:
    text = RELEASE_YML.read_text(encoding="utf-8")
    names_read = {name for name in re.findall(r"secrets\.([A-Z][A-Z0-9_]*)", text) if name != "GITHUB_TOKEN"}
    variable_names = set(re.findall(r"vars\.([A-Z][A-Z0-9_]*)", text))
    environments = set()
    for job in _jobs().values():
        env = job.get("environment")
        if env:
            environments.add(env["name"] if isinstance(env, dict) else str(env))
    assert {"PLUGIN_REPO_DEPLOY_KEY", "OVSX_PAT"} <= names_read and "VSCE_TRUSTED_PUBLISHING" in variable_names
    prose = _prose()
    missing = sorted(n for n in names_read | variable_names | environments if f"`{n}`" not in prose)
    assert not missing, f"docs/RELEASING.md does not name: {missing}"


# ---- the tools those jobs run ------------------------------------------------------------


def test_one_pinned_mcp_publisher_verified_before_it_is_unpacked() -> None:
    plugin_jobs = yaml.safe_load(AGENT_PLUGIN_YML.read_text(encoding="utf-8"))["jobs"]
    release = _jobs()["mcp-registry"]
    version = release["env"]["MCP_PUBLISHER_VERSION"]
    assert re.fullmatch(r"v\d+\.\d+\.\d+", version)
    assert plugin_jobs["registry-validate"]["env"]["MCP_PUBLISHER_VERSION"] == version
    assert f"mcp-publisher` {version}" in _prose()
    [download] = [s["run"] for s in _steps(release) if "mcp-publisher_" in str(s.get("run", ""))]
    assert download.index("cosign verify-blob") < download.index("tar xzf")
    assert any(str(s.get("uses", "")).startswith("sigstore/cosign-installer@") for s in _steps(release))


def test_vsce_and_ovsx_are_exact_dev_dependencies_run_without_a_fetch() -> None:
    dev = json.loads(EXTENSION_PACKAGE.read_text(encoding="utf-8"))["devDependencies"]
    for package in ("@vscode/vsce", "ovsx"):
        assert re.fullmatch(r"\d+\.\d+\.\d+", dev[package]), (package, dev[package])
    runs = [str(s.get("run", "")) for s in _steps(_jobs()["vscode-extension"])]
    calls = [line.strip() for run in runs for line in run.splitlines() if re.search(r"\b(vsce|ovsx) (package|publish)\b", line)]
    assert len(calls) == 4, calls
    for call in calls:
        assert call.startswith(("npx --no-install vsce ", "npx --no-install ovsx ")), call


def test_only_the_pushing_jobs_keep_credentials_and_only_for_their_own_repository() -> None:
    """The plugin mirror, the tap and the bucket push, each to its own
    repository with that repository's credential; every other checkout,
    their checkouts of this repository included, drops its credentials."""
    kept: dict[str, list[dict[str, Any]]] = {}
    for key, job in _jobs().items():
        for step in _steps(job):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                options = step.get("with") or {}
                if options.get("persist-credentials") is not False:
                    kept.setdefault(key, []).append(options)
    assert set(kept) == set(PUSHING_CHECKOUTS)
    for key, (repository, credential, value) in PUSHING_CHECKOUTS.items():
        [options] = kept[key]
        assert options["persist-credentials"] is True, key
        assert options["repository"] == repository, key
        assert options[credential] == value, key
        assert not ({"ssh-key", "token"} - {credential}) & set(options), key
