"""Release builds are attested by a reusable workflow: SLSA v1 Build L3.

Until this change the image's provenance was signed inside release.yml, the
workflow that also holds the `pypi` environment and the publishing secrets, so
the signer was whatever that workflow ran (Build L2); the wheel had no GitHub
attestation at all, the image had no SBOM attestation, and the image build read
and wrote the GitHub Actions cache that other runs share. These tests hold the
shape that fixes each:

- release.yml writes no attestation itself; build-and-attest.yml, which
  release.yml's `build` job calls, attests the wheel and sdist (`dist/*`), the
  pushed image and the image's SBOM, and each standalone binary archive on the
  runner that built and smoke-tested it, and no build there touches `type=gha`;
- the binaries' checksums file is signed with the rule bundle and attached with
  the archives;
- `pypi` publishes the files the build attested, and the build sits behind the
  same three gates as every publishing job;
- the caller hands the reusable workflow no secrets, and a dry run
  (build-dry-run.yml, `push: false`) pushes nothing and attests nothing;
- a pushing build refuses a version that is not the tag it runs for;
- the release's own check uses the signer docs/verify.md gives users, and gates
  nothing;
- the Homebrew tap, Scoop bucket and winget jobs run in the `distribution`
  environment after the release, gate nothing, render from the checksums file
  the release carries, and skip green with a notice until the owner's setup
  exists (their first steps are run here with bash and a stand-in `gh`);
- every `uses:` is pinned to a commit, or calls a workflow in this repository.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
RELEASE = WORKFLOWS / "release.yml"
BUILD = WORKFLOWS / "build-and-attest.yml"
DRY_RUN = WORKFLOWS / "build-dry-run.yml"
VERIFY_DOC = REPO / "docs" / "verify.md"

SIGNER = "sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml"
IMAGE = "ghcr.io/sattyamjjain/agent-audit-kit"
GATES = {"bundled-feeds", "cve-response-gate", "test"}
ATTEST = "actions/attest@"

_SHA_PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
_USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")


def _load(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _jobs(path: Path) -> dict[str, Any]:
    return _load(path)["jobs"]


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def _needs(job: dict[str, Any]) -> set[str]:
    needs = job.get("needs") or []
    return {needs} if isinstance(needs, str) else set(needs)


def _triggers(path: Path) -> dict[str, Any]:
    doc = _load(path)
    # PyYAML reads the bare key `on` as the boolean True (YAML 1.1).
    return doc.get("on", doc.get(True))


def _attest_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in _steps(job) if str(s.get("uses", "")).startswith(ATTEST)]


# ---- who signs ---------------------------------------------------------------------------


def test_release_yml_writes_no_attestation_itself() -> None:
    text = RELEASE.read_text(encoding="utf-8")
    assert "actions/attest" not in text, "release.yml attests something; the signer must be build-and-attest.yml"
    # Only the call into the reusable workflow may grant the write scope.
    writers = {key for key, job in _jobs(RELEASE).items() if (job.get("permissions") or {}).get("attestations") == "write"}
    assert writers == {"build"}


def test_release_yml_calls_the_reusable_build_behind_the_gates_with_no_secrets() -> None:
    build = _jobs(RELEASE)["build"]
    assert build["uses"] == "./.github/workflows/build-and-attest.yml"
    # And the macOS suite, which pull requests do not run (macos.yml).
    assert _needs(build) == GATES | {"test-macos"}
    assert build["with"] == {"version": "${{ github.ref_name }}", "push": True}
    # GitHub hands a called workflow GITHUB_TOKEN by itself; anything more would
    # put the release's other secrets inside the build the provenance vouches for.
    assert "secrets" not in build
    assert build["permissions"] == {
        "contents": "read", "packages": "write", "id-token": "write", "attestations": "write",
    }


def test_the_reusable_workflow_is_only_called() -> None:
    triggers = _triggers(BUILD)
    assert set(triggers) == {"workflow_call"}
    inputs = triggers["workflow_call"]["inputs"]
    assert inputs["version"]["type"] == "string" and inputs["version"]["required"] is True
    assert inputs["push"]["type"] == "boolean" and inputs["push"]["default"] is True
    assert _load(BUILD)["permissions"] == {"contents": "read"}


def test_the_wheel_and_sdist_are_attested() -> None:
    wheel = _jobs(BUILD)["wheel"]
    [attest] = _attest_steps(wheel)
    assert attest["with"] == {"subject-path": "dist/*"}
    assert wheel["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}


def test_the_image_and_its_sbom_are_attested_by_digest() -> None:
    image = _jobs(BUILD)["image"]
    assert image["env"]["IMAGE"] == IMAGE
    provenance, sbom = _attest_steps(image)
    for step in (provenance, sbom):
        assert step["with"]["subject-name"] == "${{ env.IMAGE }}"
        assert step["with"]["subject-digest"] == "${{ steps.push.outputs.digest }}"
        assert step["with"]["push-to-registry"] is True
    assert "sbom-path" not in provenance["with"] and "predicate-type" not in provenance["with"]
    [generate] = [s for s in _steps(image) if str(s.get("uses", "")).startswith("anchore/sbom-action@")]
    assert generate["with"]["format"] == "cyclonedx-json"
    assert sbom["with"]["sbom-path"] == generate["with"]["output-file"]
    names = [s.get("name", "") for s in _steps(image)]
    assert names.index("Build and push") < names.index(provenance["name"]) < names.index(generate["name"])
    assert names.index(generate["name"]) < names.index("The SBOM lists components") < names.index(sbom["name"])
    assert image["permissions"] == {
        "contents": "read", "packages": "write", "id-token": "write", "attestations": "write",
    }


def test_each_binary_is_attested_on_the_runner_that_smoke_tested_it() -> None:
    """Built from the wheel the job above attested, smoke-tested on its own
    runner, and only then attested and handed on."""
    binaries = _jobs(BUILD)["binaries"]
    assert _needs(binaries) == {"version", "wheel"}
    assert binaries["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    [attest] = _attest_steps(binaries)
    assert attest["with"] == {"subject-path": "${{ steps.name.outputs.archive }}"}
    assert attest["if"] == "inputs.push"
    steps = _steps(binaries)
    names = [s.get("name", "") for s in steps]
    [download] = [s for s in steps if str(s.get("uses", "")).startswith("actions/download-artifact@")]
    assert download["with"]["name"] == "dist"
    smokes = [i for i, name in enumerate(names) if name.startswith("Smoke-test")]
    builds = [i for i, name in enumerate(names) if name.startswith("Build (")]
    keep = names.index("Keep the binary for the checksums")
    assert len(smokes) == 3 and len(builds) == 2
    assert max(builds) < min(smokes) and max(smokes) < names.index(attest["name"]) < keep
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "packaging/pyinstaller/build.py" in runs and runs.count("packaging/pyinstaller/smoke.py") == 3
    assert "--network none" in runs and "sandbox-exec" in runs
    for step in steps:
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            assert step["with"]["persist-credentials"] is False


def test_the_checksums_file_is_signed_and_attached_with_the_archives() -> None:
    outputs = _triggers(BUILD)["workflow_call"]["outputs"]
    assert outputs["binaries-artifact"]["value"] == "${{ jobs.binaries-checksums.outputs.artifact }}"
    assert outputs["checksums-file"]["value"] == "${{ jobs.binaries-checksums.outputs.checksums }}"
    checksums = _jobs(BUILD)["binaries-checksums"]
    assert _needs(checksums) == {"version", "binaries"} and checksums["permissions"] == {"contents": "read"}
    [upload] = [s for s in _steps(checksums) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert checksums["outputs"]["artifact"] == upload["with"]["name"] == "binaries"
    assert "packaging/assets.py checksums" in "\n".join(str(s.get("run", "")) for s in _steps(checksums))

    jobs = _jobs(RELEASE)
    sign = jobs["bundle-and-sign"]
    assert _needs(sign) == GATES | {"build"}
    assert sign["env"]["CHECKSUMS"] == "${{ needs.build.outputs.checksums-file }}"
    [sigstore] = [s for s in _steps(sign) if str(s.get("uses", "")).startswith("sigstore/gh-action-sigstore-python@")]
    assert "${{ env.CHECKSUMS }}" in sigstore["with"]["inputs"].splitlines()
    runs = "\n".join(str(s.get("run", "")) for s in _steps(sign))
    assert 'sha256sum --check --strict "$CHECKSUMS"' in runs

    release = _steps(jobs["github-release"])
    downloads = {
        (s.get("with") or {}).get("name") for s in release if str(s.get("uses", "")).startswith("actions/download-artifact@")
    }
    assert "${{ needs.build.outputs.binaries-artifact }}" in downloads
    [create] = [s for s in release if s.get("name") == "Create release"]
    assert "binaries/agent-audit-kit_*" in create["with"]["files"].split()


def test_no_build_reads_or_writes_the_shared_actions_cache() -> None:
    code = [line for line in BUILD.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if "type=gha" in line]
    for job in _jobs(BUILD).values():
        for step in _steps(job):
            assert not {"cache-from", "cache-to"} & set(step.get("with") or {}), step.get("name")


# ---- what gets published -----------------------------------------------------------------


def test_pypi_publishes_the_files_the_build_attested() -> None:
    jobs = _jobs(RELEASE)
    pypi = jobs["pypi"]
    assert GATES | {"build"} <= _needs(pypi)
    download, publish = _steps(pypi)
    assert download["uses"].startswith("actions/download-artifact@")
    assert download["with"] == {"name": "${{ needs.build.outputs.dist-artifact }}", "path": "dist"}
    assert publish["uses"].startswith("pypa/gh-action-pypi-publish@") and "with" not in publish
    outputs = _triggers(BUILD)["workflow_call"]["outputs"]
    assert outputs["dist-artifact"]["value"] == "${{ jobs.wheel.outputs.artifact }}"
    wheel = _jobs(BUILD)["wheel"]
    [upload] = [s for s in _steps(wheel) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert wheel["outputs"]["artifact"] == upload["with"]["name"] == "dist"
    assert upload["with"]["path"] == "dist/"


def test_every_job_that_used_the_image_now_waits_for_the_build() -> None:
    jobs = _jobs(RELEASE)
    assert "docker" not in jobs
    for name in ("pypi", "github-release", "mcp-registry"):
        assert "build" in _needs(jobs[name]), name
    assert "needs.build.result == 'success'" in jobs["github-release"]["if"]


# ---- a dry run, and a push that is not the tag ------------------------------------------


def test_a_dry_run_pushes_nothing_and_attests_nothing() -> None:
    assert set(_triggers(DRY_RUN)) == {"workflow_dispatch"}
    [call] = _jobs(DRY_RUN).values()
    assert call["uses"] == "./.github/workflows/build-and-attest.yml"
    assert call["with"]["push"] is False and "secrets" not in call
    assert _load(DRY_RUN)["permissions"] == {"contents": "read"}
    gated = 0
    for job in _jobs(BUILD).values():
        for step in _steps(job):
            uses = str(step.get("uses", ""))
            run = str(step.get("run", ""))
            if uses.startswith((ATTEST, "docker/login-action@")) or "--platform linux/arm64" in run:
                assert step.get("if") == "inputs.push", step.get("name")
                gated += 1
            if uses.startswith("docker/build-push-action@") and "platforms" in (step.get("with") or {}):
                assert step["with"]["push"] == "${{ inputs.push }}"
                gated += 1
    # The CI templates job (scripts/render_ci_templates.py) needs a pushed digest,
    # so a dry run skips it whole, besides its attest step's own gate.
    assert _jobs(BUILD)["ci-templates"]["if"] == "inputs.push"
    # The binaries job runs on a dry run: only its attest step is gated.
    assert "if" not in _jobs(BUILD)["binaries"]
    assert gated == 8, gated


def _version_script() -> str:
    [step] = [s for s in _steps(_jobs(BUILD)["version"]) if s.get("id") == "version"]
    assert step["env"] == {"VERSION": "${{ inputs.version }}", "PUSH": "${{ inputs.push }}"}
    return str(step["run"])


@pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="runs the step with bash")
@pytest.mark.parametrize(("version", "push", "ref", "expected"), [
    ("v1.2.3", "true", "refs/tags/v1.2.3", "1.2.3"),
    ("1.2.3", "true", "refs/tags/v1.2.3", "1.2.3"),
    ("v1.2.3", "true", "refs/heads/main", None),
    ("v1.2.4", "true", "refs/tags/v1.2.3", None),
    ("v1.2.3", "true", "refs/tags/1.2.3", None),
    ("dry-run", "false", "refs/heads/ci/slsa", "dry-run"),
    ("ci/slsa", "false", "refs/heads/ci/slsa", None),
    ("a b", "false", "refs/heads/main", None),
    ("", "false", "refs/heads/main", None),
])
def test_a_pushing_build_runs_only_for_its_own_tag(
    tmp_path: Path, version: str, push: str, ref: str, expected: str | None,
) -> None:
    output = tmp_path / "output"
    output.touch()
    env = {**os.environ, "VERSION": version, "PUSH": push, "GITHUB_REF": ref, "GITHUB_OUTPUT": str(output)}
    result = subprocess.run(
        ["bash", "-e", "-c", _version_script()], env=env, capture_output=True, text=True, timeout=30,
    )
    if expected is None:
        assert result.returncode != 0 and "::error::" in result.stdout, result.stdout
        assert output.read_text(encoding="utf-8") == ""
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert output.read_text(encoding="utf-8") == f"version={expected}\n"


# ---- the release's own check, and the page users read ------------------------------------


def test_verify_attestations_uses_the_documented_signer_and_gates_nothing() -> None:
    jobs = _jobs(RELEASE)
    job = jobs["verify-attestations"]
    assert _needs(job) == {"build", "publish-release"}
    assert job["if"] == "${{ !cancelled() && needs.publish-release.result == 'success' }}"
    assert not [key for key, other in jobs.items() if "verify-attestations" in _needs(other)]
    assert job["permissions"] == {"contents": "read", "attestations": "read", "packages": "read"}
    assert job["env"]["SIGNER"] == SIGNER and job["env"]["IMAGE"] == IMAGE
    runs = "\n".join(str(s.get("run", "")) for s in _steps(job))
    for needed in (
        'gh attestation verify "oci://${IMAGE}:${VERSION}"', 'gh attestation verify "$file"',
        '--signer-workflow "$SIGNER" --source-ref "$GITHUB_REF" --deny-self-hosted-runners',
        "https://slsa.dev/provenance/v1 https://cyclonedx.org/bom", '"$DIGEST"',
        "pypi-attestations verify pypi", "verify-bundle assets/rules.json",
        "refuses assets/rules.json", "refuses tampered/rules.json", "scan /project --format json --fail-on none",
        'verify-bundle "bin/$sums" --signature "bin/$sums.sigstore.json" --tag "$GITHUB_REF_NAME"',
        'sha256sum --check --strict "$sums"', 'gh attestation verify "bin/$archive"',
        '"$aak" scan "$GITHUB_WORKSPACE/tests/fixtures/cves/cve-2026-94044-mcp-route/vulnerable"',
    ):
        assert needed in runs, needed
    pinned = job["env"]["PYPI_ATTESTATIONS_VERSION"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", pinned)
    assert f'pip install "pypi-attestations=={pinned}"' in VERIFY_DOC.read_text(encoding="utf-8")


def test_the_verify_page_names_the_signer_and_is_in_the_nav() -> None:
    doc = VERIFY_DOC.read_text(encoding="utf-8")
    assert BUILD.is_file()
    assert doc.count(f"--signer-workflow {SIGNER}") >= 3
    assert "--predicate-type https://cyclonedx.org/bom" in doc
    assert "verify-bundle rules.json --signature rules.json.sigstore.json" in doc
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        from nav_liveness import nav_sources
    finally:
        sys.path.pop(0)
    assert "verify.md" in nav_sources((REPO / "mkdocs.yml").read_text(encoding="utf-8"))
    body = next(s["with"]["body"] for s in _steps(_jobs(RELEASE)["github-release"]) if s.get("name") == "Create release")
    assert body.count(f"--signer-workflow {SIGNER}") == 3
    assert "## The standalone binaries" in doc and 'gh attestation verify "$A"' in doc


# ---- the package-manager jobs -----------------------------------------------------------

CHANNEL_JOBS = ("homebrew-tap", "scoop-bucket", "winget")
_RENDER = "source/scripts/render_packaging.py"
_NO_BASH = sys.platform == "win32" or shutil.which("bash") is None


def _render_packaging() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location("aak_render_packaging", REPO / "scripts" / "render_packaging.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _runs(job: dict[str, Any]) -> str:
    """The job's scripts, continuation lines joined, whitespace collapsed."""
    text = "\n".join(str(s.get("run", "")) for s in _steps(job)).replace("\\\n", " ")
    return " ".join(text.split())


def test_each_channel_job_publishes_the_release_from_the_distribution_environment() -> None:
    jobs = _jobs(RELEASE)
    for name in CHANNEL_JOBS:
        job = jobs[name]
        assert job["environment"] == "distribution", name
        assert _needs(job) == {"publish-release"}, name
        assert job["if"] == "${{ !cancelled() && needs.publish-release.result == 'success' }}", name
        assert job["permissions"] == {"contents": "read"}, name
        runs = _runs(job)
        assert 'gh release download "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY"' in runs, name
        assert '--pattern "$sums"' in runs and 'sums="agent-audit-kit_${version}_checksums.txt"' in runs, name
        assert f'{_RENDER} --version "$version" --checksums' in runs, name
    # Gates nothing: no job waits for a channel job.
    assert not [key for key, job in jobs.items() if set(CHANNEL_JOBS) & _needs(job)]


def test_the_tap_and_bucket_jobs_push_only_what_was_rendered_to_their_own_repository() -> None:
    jobs = _jobs(RELEASE)
    for name, repository, rendered, kept in (
        ("homebrew-tap", "sattyamjjain/homebrew-tap", "homebrew/Formula/agent-audit-kit.rb", "Formula/agent-audit-kit.rb"),
        ("scoop-bucket", "sattyamjjain/scoop-bucket", "scoop/bucket/agent-audit-kit.json", "bucket/agent-audit-kit.json"),
    ):
        steps = _steps(jobs[name])
        checkouts = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
        assert [s["with"].get("repository") for s in checkouts] == [None, repository], name
        runs = _runs(jobs[name])
        assert f'cp "$RUNNER_TEMP/rendered/{rendered}" {kept}' in runs and f"git add {kept}" in runs, name
        assert 'git push origin "HEAD:refs/heads/${branch}"' in runs, name
        assert "--force" not in runs, name


def test_winget_runs_one_checked_wingetcreate_with_the_token_off_the_command_line() -> None:
    job = _jobs(RELEASE)["winget"]
    assert job["runs-on"] == "windows-2025" and job["defaults"]["run"]["shell"] == "bash"
    assert re.fullmatch(r"v\d+\.\d+\.\d+\.\d+", job["env"]["WINGETCREATE_VERSION"])
    assert re.fullmatch(r"[0-9a-f]{64}", job["env"]["WINGETCREATE_SHA256"])
    steps = _steps(job)
    [download] = [i for i, s in enumerate(steps) if "curl" in str(s.get("run", "")) and "wingetcreate" in str(s.get("run", ""))]
    [submit] = [i for i, s in enumerate(steps) if "wingetcreate.exe submit" in str(s.get("run", ""))]
    assert download < submit
    assert 'sha256sum --check --strict' in steps[download]["run"]
    assert steps[submit]["env"] == {"WINGET_CREATE_GITHUB_TOKEN": "${{ secrets.WINGET_TOKEN }}"}
    assert "--token" not in steps[submit]["run"] and "WINGET_TOKEN" not in steps[submit]["run"]
    # The manifests it submits are the ones render_packaging.py wrote.
    winget_dir = _render_packaging().WINGET_DIR
    assert f'"rendered/winget/{winget_dir}/${{version}}"' in steps[submit]["run"]
    assert f'package="{winget_dir}"' in steps[0]["run"]


def _gate(job: str, tmp_path: Path, has_token: str, **env: str) -> tuple[subprocess.CompletedProcess[str], str, str]:
    """Run a channel job's first step as the runner would; returns the result,
    what it wrote to GITHUB_OUTPUT and what it wrote to the step summary."""
    output, summary = tmp_path / "output", tmp_path / "summary"
    output.touch()
    summary.touch()
    environ = {
        **os.environ, **env, "HAS_TOKEN": has_token, "GITHUB_REF_NAME": "v0.7.0",
        "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", _steps(_jobs(RELEASE)[job])[0]["run"]],
        env=environ, capture_output=True, text=True, timeout=30,
    )
    return result, output.read_text(encoding="utf-8"), summary.read_text(encoding="utf-8")


def _fake_gh(tmp_path: Path) -> str:
    """A `gh` that answers `gh api repos/microsoft/winget-pkgs/contents/<path>`:
    listed when <path> is in FAKE_LISTED, a 502 when FAKE_ERROR is set, else a
    404, as gh prints them. Every call is logged to FAKE_LOG."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(
        "#!/usr/bin/env bash\n"
        'echo "$*" >> "$FAKE_LOG"\n'
        'path="${2#repos/microsoft/winget-pkgs/contents/}"\n'
        'case " ${FAKE_LISTED:-} " in *" $path "*) echo 3; exit 0 ;; esac\n'
        'if [ -n "${FAKE_ERROR:-}" ]; then echo "gh: Server Error (HTTP 502)" >&2; exit 1; fi\n'
        'echo "gh: Not Found (HTTP 404)" >&2\n'
        "exit 1\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    return f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"


@pytest.mark.skipif(_NO_BASH, reason="runs the step with bash")
@pytest.mark.parametrize("job", CHANNEL_JOBS)
def test_a_channel_job_without_its_token_skips_green_and_says_so(tmp_path: Path, job: str) -> None:
    path = _fake_gh(tmp_path)
    log = tmp_path / "gh.log"
    result, output, summary = _gate(job, tmp_path, "false", PATH=path, FAKE_LOG=str(log))
    assert result.returncode == 0, result.stdout + result.stderr
    assert output == "configured=false\n"
    assert "::notice title=" in result.stdout and "skipped" in summary
    assert "TOKEN" in summary and "docs/RELEASING.md section 8" in summary
    assert not log.exists(), "the token check runs before anything is fetched"


@pytest.mark.skipif(_NO_BASH, reason="runs the step with bash")
@pytest.mark.parametrize("job", ("homebrew-tap", "scoop-bucket"))
def test_the_tap_and_bucket_run_once_their_token_is_set(tmp_path: Path, job: str) -> None:
    result, output, summary = _gate(job, tmp_path, "true")
    assert result.returncode == 0 and output == "configured=true\n" and summary == "", result.stdout


_PACKAGE = "manifests/s/Sattyamjjain/AgentAuditKit"


@pytest.mark.skipif(_NO_BASH, reason="runs the step with bash")
@pytest.mark.parametrize(("listed", "configured", "says"), [
    ("", "false", "does not list Sattyamjjain.AgentAuditKit yet"),
    (_PACKAGE, "true", ""),
    (f"{_PACKAGE} {_PACKAGE}/0.7.0", "false", "already lists Sattyamjjain.AgentAuditKit 0.7.0"),
])
def test_winget_submits_only_once_the_package_is_listed_and_this_version_is_not(
    tmp_path: Path, listed: str, configured: str, says: str,
) -> None:
    log = tmp_path / "gh.log"
    result, output, summary = _gate(
        "winget", tmp_path, "true", PATH=_fake_gh(tmp_path), FAKE_LOG=str(log), FAKE_LISTED=listed,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert output == f"configured={configured}\n"
    assert (says in summary) if says else summary == ""
    assert log.read_text(encoding="utf-8").startswith(f"api repos/microsoft/winget-pkgs/contents/{_PACKAGE} ")


@pytest.mark.skipif(_NO_BASH, reason="runs the step with bash")
def test_winget_fails_rather_than_skips_when_github_does_not_answer(tmp_path: Path) -> None:
    result, output, _ = _gate(
        "winget", tmp_path, "true", PATH=_fake_gh(tmp_path), FAKE_LOG=str(tmp_path / "gh.log"), FAKE_ERROR="1",
    )
    assert result.returncode != 0 and "::error::" in result.stdout and "HTTP 502" in result.stdout
    assert output == ""


# ---- pins ------------------------------------------------------------------------------


@pytest.mark.parametrize("path", [RELEASE, BUILD, DRY_RUN], ids=lambda p: p.name)
def test_every_uses_is_pinned_to_a_commit_or_is_a_workflow_here(path: Path) -> None:
    """A third-party action is pinned to a 40-hex commit with its version in a
    comment. The one other form is `./.github/workflows/<file>`, a reusable
    workflow in this repository, which GitHub runs at the caller's own commit, so
    a SHA would add nothing.

    SLSA's own generator (slsa-framework/slsa-github-generator) is not used: its
    reusable workflows must be called by tag, which this rule refuses, and
    `actions/attest` inside build-and-attest.yml gives the same separation of the
    signer from the release workflow while staying SHA-pinned.
    """
    text = path.read_text(encoding="utf-8")
    comments = {}
    for line in text.splitlines():
        match = _USES_LINE.match(line)
        if match:
            comments[match.group(1)] = match.group(2)
    refs = [
        str(ref)
        for job in _jobs(path).values()
        for ref in ([job["uses"]] if "uses" in job else [s["uses"] for s in _steps(job) if "uses" in s])
    ]
    assert refs
    local = set()
    for ref in refs:
        if ref.startswith("./"):
            assert re.fullmatch(r"\./\.github/workflows/[\w.-]+\.yml", ref) and (REPO / ref).is_file(), ref
            local.add(ref)
            continue
        assert _SHA_PINNED.match(ref), f"{path.name}: {ref} is not pinned to a commit"
        assert re.match(r"\s*# v\d", comments[ref]), f"{path.name}: {ref} has no version comment"
    assert "slsa-framework/" not in text
    expected = {
        "release.yml": {
            "./.github/workflows/build-and-attest.yml",
            "./.github/workflows/sync-repo-metadata.yml",
            "./.github/workflows/macos.yml",
        },
        "build-and-attest.yml": set(),
        "build-dry-run.yml": {"./.github/workflows/build-and-attest.yml"},
    }
    assert local == expected[path.name]
