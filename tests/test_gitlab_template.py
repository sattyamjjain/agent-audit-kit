"""The GitLab template runs the release it ships with and files what GitLab reads.

Through 0.6.39 ``ci/gitlab/agent-audit-kit.gitlab-ci.yml`` installed 0.3.0,
filed its SARIF under ``reports:sast`` (GitLab's own SAST format, which does
not read SARIF), gated in the same job that wrote the report (GitLab drops the
report of a job that fails), declared ``stages: [test]`` (in an included file
that replaces the default stages of a project that declares none, so the
project's ``build`` and ``deploy`` jobs stopped resolving) and ran only when
one of nine paths changed. Nothing a release ran looked at the file, so the pin
never moved; ``scripts/sync_repo_metadata.py --write`` moves it now.

From 0.7.0 the report job files AAK's own GitLab SAST report (`--format
gitlab-sast`), which every tier reads, with the SARIF kept beside it for
Ultimate, and the gate files JUnit, which GitLab reads from a failed job too.

https://docs.gitlab.com/user/application_security/detect/sarif/
"""

from __future__ import annotations

import importlib.util
import re
import shlex
from pathlib import Path
from typing import Any

import click
import yaml

from agent_audit_kit import __version__
from agent_audit_kit.commands.scan import scan_cmd

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "ci" / "gitlab" / "agent-audit-kit.gitlab-ci.yml"
IMAGE = "ghcr.io/sattyamjjain/agent-audit-kit:${AAK_VERSION}"
GATE = "agent-audit-kit"
REPORT = "agent-audit-kit-report"
SAST_FILE = "gl-sast-report.json"
SARIF_FILE = "aak.sarif"
JUNIT_FILE = "aak-junit.xml"

# Top-level keywords that act on the whole pipeline. In an included file each
# one merges into, or replaces, the including project's own: `stages:` was the
# one that broke pipelines, and the others would do the same to its defaults.
_GLOBAL_KEYWORDS = {
    "stages", "default", "workflow", "variables", "include", "image",
    "services", "cache", "before_script", "after_script",
}


def _config() -> dict[str, Any]:
    data = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    assert isinstance(data, dict), "the template must be a YAML mapping"
    return data


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    """GitLab's `extends` merge: mappings merge key by key, anything else is replaced."""
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def _resolve(config: dict[str, Any], name: str) -> dict[str, Any]:
    job = config[name]
    parents = job.get("extends") or []
    merged: dict[str, Any] = {}
    for parent in [parents] if isinstance(parents, str) else parents:
        merged = _merge(merged, _resolve(config, parent))
    return _merge(merged, {k: v for k, v in job.items() if k != "extends"})


def _jobs() -> dict[str, dict[str, Any]]:
    """Every job GitLab would run, with `extends` applied."""
    config = _config()
    return {
        name: _resolve(config, name)
        for name, job in config.items()
        if isinstance(job, dict) and not name.startswith(".")
    }


def _reports(job: dict[str, Any]) -> dict[str, Any]:
    return (job.get("artifacts") or {}).get("reports") or {}


def _argv(job: dict[str, Any]) -> list[str]:
    """The job's one script line, with its own variables filled in, as argv."""
    (line,) = job["script"]
    variables = job.get("variables") or {}
    line = re.sub(r"\$\{(\w+)\}", lambda m: str(variables[m.group(1)]), line)
    return shlex.split(line)


def _option_value(argv: list[str], *names: str) -> str | None:
    for i, token in enumerate(argv):
        if token in names and i + 1 < len(argv):
            return argv[i + 1]
    return None


def test_the_template_parses_and_keeps_its_jobs() -> None:
    """Projects extend `.agent-audit-kit` (the header says to), so it stays the gate."""
    config = _config()
    for name in (".agent-audit-kit-base", ".agent-audit-kit", ".agent-audit-kit-report", GATE, REPORT):
        assert isinstance(config.get(name), dict), f"the template lost its {name!r} job"
    assert config[GATE]["extends"] == ".agent-audit-kit"
    assert config[REPORT]["extends"] == ".agent-audit-kit-report"
    assert set(_jobs()) == {GATE, REPORT}


def test_the_template_sets_nothing_pipeline_wide() -> None:
    """An included `stages:` replaced the default stages of a project that set none."""
    found = _GLOBAL_KEYWORDS & set(_config())
    assert not found, f"the template sets pipeline-wide keywords: {sorted(found)}"


def test_the_template_pins_this_release() -> None:
    for name, job in _jobs().items():
        assert job["variables"]["AAK_VERSION"] == __version__, (
            f"{name} runs AAK_VERSION {job['variables']['AAK_VERSION']!r}, the package is "
            f"{__version__}. Run `python scripts/sync_repo_metadata.py --write`."
        )


def test_the_include_url_names_this_release_tag() -> None:
    """main's template names an image tag that does not exist until the tag is pushed."""
    text = TEMPLATE.read_text(encoding="utf-8")
    urls = re.findall(r"https://raw\.githubusercontent\.com/\S+?\.gitlab-ci\.yml", text)
    assert urls, "the header shows no include URL"
    expected = (
        "https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/"
        f"v{__version__}/ci/gitlab/agent-audit-kit.gitlab-ci.yml"
    )
    assert urls == [expected]


def test_both_jobs_run_the_release_image() -> None:
    for name, job in _jobs().items():
        assert job["image"] == {"name": IMAGE, "entrypoint": [""]}, (
            f"{name} must run the release image with `entrypoint: [\"\"]`, or GitLab's "
            "shell arguments reach the image's CLI entrypoint"
        )
        assert job["stage"] == "test"


def test_the_report_job_files_sast_from_a_job_that_cannot_fail() -> None:
    job = _jobs()[REPORT]
    argv = _argv(job)
    assert _reports(job) == {"sast": SAST_FILE}
    assert job["artifacts"]["when"] == "always"
    assert set(job["artifacts"]["paths"]) == {SAST_FILE, SARIF_FILE}
    assert _option_value(argv, "--format") == "gitlab-sast"
    assert _option_value(argv, "--output", "-o") == SAST_FILE
    assert _option_value(argv, "--extra-report") == f"sarif={SARIF_FILE}"
    assert _option_value(argv, "--fail-on") == "none"
    assert "--ci" not in argv


def test_the_gate_job_gates_and_files_only_junit() -> None:
    """GitLab drops a failed job's security report but reads its JUnit (`when: always`)."""
    job = _jobs()[GATE]
    argv = _argv(job)
    assert _reports(job) == {"junit": JUNIT_FILE}
    assert job["artifacts"]["when"] == "always"
    assert _option_value(argv, "--extra-report") == f"junit={JUNIT_FILE}"
    assert _option_value(argv, "--fail-on") not in (None, "none")


def test_only_a_job_that_cannot_fail_files_a_security_report() -> None:
    for name, job in _jobs().items():
        security = {"sast", "sarif"} & set(_reports(job))
        assert not security or _option_value(_argv(job), "--fail-on") == "none", (
            f"{name} files {sorted(security)} from a job that can fail, which GitLab drops"
        )
        sast = str(_reports(job).get("sast", ""))
        assert not sast.endswith(".sarif"), f"{name} files SARIF under reports:sast, which does not read it"


def test_no_job_is_limited_to_changed_paths() -> None:
    """The old `rules: changes` list skipped CLAUDE.md, hook settings and lockfiles."""
    for name, job in _jobs().items():
        for key in ("rules", "only", "except"):
            assert key not in job, f"{name} sets {key!r}; the including project adds its own"


def test_every_option_the_jobs_pass_is_one_scan_accepts() -> None:
    """A renamed flag or a bad default would fail every including pipeline at exit 2."""
    params = {opt: p for p in scan_cmd.params for opt in p.opts}
    for name, job in _jobs().items():
        argv = _argv(job)
        assert argv[:3] == ["agent-audit-kit", "scan", "."], f"{name}: {argv}"
        rest = argv[3:]
        i = 0
        while i < len(rest):
            param = params.get(rest[i])
            assert param is not None, f"{name}: `aak scan` has no option {rest[i]!r}"
            if getattr(param, "is_flag", False):
                i += 1
                continue
            value = rest[i + 1]
            if isinstance(param.type, click.Choice):
                assert value in param.type.choices, f"{name}: {rest[i]} {value!r} is not a choice"
            i += 2


def _sync_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "_sync_repo_metadata_for_gitlab", REPO / "scripts" / "sync_repo_metadata.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_release_bump_moves_the_pin_and_the_include(tmp_path: Path) -> None:
    """The release cut runs `sync_repo_metadata.py --write`; it must reach this file."""
    module = _sync_module()
    assert TEMPLATE in module._iter_docs()

    bumped = "9.9.9"
    ref = f"sattyamjjain/agent-audit-kit@v{bumped}"
    original = TEMPLATE.read_text(encoding="utf-8")
    assert module._drifts(original, ref, bumped), "--check would not see a stale template"

    copy = tmp_path / TEMPLATE.name
    copy.write_text(original, encoding="utf-8")
    wrote, count = module._rewrite(copy, ref, bumped)
    assert wrote and count == 2, f"expected the variable and the include URL, got {count}"
    text = copy.read_text(encoding="utf-8")
    assert not module._drifts(text, ref, bumped)
    assert __version__ not in text
    assert f"/v{bumped}/ci/gitlab/" in text
    assert yaml.safe_load(text)[".agent-audit-kit-base"]["variables"]["AAK_VERSION"] == bumped
