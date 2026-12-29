"""scripts/render_ci_templates.py pins every template to one digest and wheel hash, and nothing else.

The templates under ci/ pin the release by tag. A release renders copies pinned
by digest (build-and-attest.yml's `ci-templates` job), attests the archive and
attaches it (release.yml's `ci-templates` job). These tests hold the renderer to
changing only the pins, refusing what it cannot pin, and writing the same bytes
twice, and the two jobs to the shape that runs it.
"""

from __future__ import annotations

import difflib
import hashlib
import importlib.util
import io
import re
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from agent_audit_kit import __version__

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "render_ci_templates.py"
WORKFLOWS = REPO / ".github" / "workflows"
IMAGE = "ghcr.io/sattyamjjain/agent-audit-kit"
DIGEST = "sha256:" + "ab" * 32
WHEEL_SHA = "cd" * 32


def _module() -> Any:
    spec = importlib.util.spec_from_file_location("_render_ci_templates", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def render() -> Any:
    return _module()


def _changed_lines(before: str, after: str) -> list[str]:
    return [line for line in difflib.ndiff(before.splitlines(), after.splitlines()) if line[:1] in "+-"]


def test_rendering_moves_every_pin_and_nothing_else(render: Any) -> None:
    rendered = render.render_tree(REPO, __version__, DIGEST, WHEEL_SHA)
    assert sorted(rendered) == sorted(p.relative_to(REPO).as_posix() for p in (REPO / "ci").rglob("*") if p.is_file())
    for name, text in rendered.items():
        original = (REPO / name).read_text(encoding="utf-8")
        for line in _changed_lines(original, text):
            if line.startswith("-"):
                assert (IMAGE in line or "agent-audit-kit==" in line), f"{name}: rendering changed {line!r}"
            else:
                assert DIGEST.split(":")[1] in line or WHEEL_SHA in line or "aak-wheel" in line or (
                    line[1:].strip() == "command: |"
                ), f"{name}: rendering added {line!r}"
        if name.endswith((".yml", ".yaml")):
            assert isinstance(yaml.safe_load(text), dict)


def test_every_image_reference_carries_the_digest(render: Any) -> None:
    for name, text in render.render_tree(REPO, __version__, DIGEST, WHEEL_SHA).items():
        for match in re.finditer(re.escape(IMAGE) + r"[:@][^\s'\"`)]+", text):
            assert match.group(0).endswith(DIGEST) or match.group(0) == f"{IMAGE}@{DIGEST}", (name, match.group(0))
        assert "<digest>" not in text.split("oci://", 1)[-1].split("\n", 1)[0], name


def test_the_circleci_install_checks_the_wheel_hash(render: Any) -> None:
    text = render.render_tree(REPO, __version__, DIGEST, WHEEL_SHA)["ci/circleci/config.yml"]
    wheel = f"aak-wheel/agent_audit_kit-{__version__}-py3-none-any.whl"
    [install] = [s["run"] for s in yaml.safe_load(text)["jobs"]["agent-audit-kit"]["steps"]
                 if isinstance(s, dict) and s.get("run", {}).get("name") == "Install agent-audit-kit"]
    assert install["command"].splitlines() == [
        f'python -m pip download --no-deps --only-binary=:all: --dest aak-wheel "agent-audit-kit=={__version__}"',
        f'echo "{WHEEL_SHA}  {wheel}" | sha256sum --check -',
        f"python -m pip install {wheel}",
    ]


def _tree(tmp_path: Path, name: str, text: str) -> Path:
    (tmp_path / "ci" / "x").mkdir(parents=True)
    (tmp_path / "ci" / "x" / name).write_text(text, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("text", [
    f"image: {IMAGE}:0.0.1\n",
    f"image: {IMAGE}:{__version__}@{DIGEST}\n",
    "command: pip install \"agent-audit-kit==0.0.1\"\n",
    f"# pip install agent-audit-kit=={__version__} in a comment\n",
    f"run: pip install agent-audit-kit=={__version__} pyyaml\n",
    f"image: {IMAGE}:latest\n",
])
def test_a_pin_it_cannot_render_is_refused(render: Any, tmp_path: Path, text: str) -> None:
    with pytest.raises(render.RenderError, match="x/t.yml"):
        render.render_tree(_tree(tmp_path, "t.yml", text), __version__, DIGEST, WHEEL_SHA)


def test_a_render_that_breaks_the_yaml_is_refused(render: Any, tmp_path: Path) -> None:
    with pytest.raises(render.RenderError, match="no longer parses"):
        render.render_tree(_tree(tmp_path, "t.yml", "a: [\n"), __version__, DIGEST, WHEEL_SHA)


@pytest.mark.parametrize(("version", "digest", "wheel"), [
    ("v1.2.3", DIGEST, WHEEL_SHA), ("1.2.3", "sha256:abc", WHEEL_SHA), ("1.2.3", DIGEST.upper(), WHEEL_SHA),
    ("1.2.3", DIGEST, "zz"),
])
def test_bad_arguments_are_refused(render: Any, version: str, digest: str, wheel: str) -> None:
    with pytest.raises(render.RenderError):
        render.render_tree(REPO, version, digest, wheel)


def _wheel(tmp_path: Path, version: str = __version__) -> Path:
    wheel = tmp_path / f"agent_audit_kit-{version}-py3-none-any.whl"
    wheel.write_bytes(b"not really a wheel")
    return wheel


def test_the_archive_is_the_same_bytes_twice_and_holds_the_rendered_files(
    render: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    wheel = _wheel(tmp_path)
    outs = [tmp_path / "a.tar.gz", tmp_path / "b.tar.gz"]
    for out in outs:
        assert render.main(["--version", __version__, "--digest", DIGEST, "--wheel", str(wheel),
                            "--out", str(out)]) == 0
    assert outs[0].read_bytes() == outs[1].read_bytes()
    expected = render.render_tree(REPO, __version__, DIGEST, hashlib.sha256(wheel.read_bytes()).hexdigest())
    with tarfile.open(outs[0], "r:gz") as tar:
        members = tar.getmembers()
        assert [m.name for m in members] == sorted(expected)
        for member in members:
            assert (member.mode, member.uid, member.gid, member.mtime) == (0o644, 0, 0, 1700000000)
            data = tar.extractfile(member)
            assert data is not None and data.read().decode("utf-8") == expected[member.name]


def test_the_wrong_wheel_exits_1_and_writes_nothing(
    render: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    out = tmp_path / "out.tar.gz"
    code = render.main(["--version", __version__, "--digest", DIGEST, "--wheel", str(_wheel(tmp_path, "0.0.1")),
                        "--out", str(out)])
    assert code == 1 and not out.exists()
    assert "is not the" in capsys.readouterr().err


def test_write_archive_takes_nothing_from_the_clock(render: Any, tmp_path: Path) -> None:
    out = tmp_path / "x.tar.gz"
    render.write_archive({"ci/a.yml": "a: 1\n"}, out, 0)
    raw = out.read_bytes()
    assert raw[4:8] == b"\x00\x00\x00\x00", "the gzip header carries a timestamp"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        assert tar.getmember("ci/a.yml").mtime == 0


# ---- the jobs that run it ---------------------------------------------------------------


def _jobs(name: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]


def test_the_build_renders_after_the_push_and_attests_the_archive() -> None:
    job = _jobs("build-and-attest.yml")["ci-templates"]
    assert set(job["needs"]) == {"version", "wheel", "image"}
    assert job["if"] == "inputs.push"
    assert job["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert job["env"]["DIGEST"] == "${{ needs.image.outputs.digest }}"
    steps = job["steps"]
    [run] = [s for s in steps if "render_ci_templates.py" in str(s.get("run", ""))]
    for needed in ('--version "$VERSION"', '--digest "$DIGEST"', "--wheel", '--out "ci-templates-${VERSION}.tar.gz"'):
        assert needed in run["run"], needed
    [attest] = [s for s in steps if str(s.get("uses", "")).startswith("actions/attest@")]
    assert attest["if"] == "inputs.push" and attest["with"] == {"subject-path": "ci-templates-*.tar.gz"}
    [upload] = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert upload["with"]["name"] == job["outputs"]["artifact"] == "ci-templates"
    outputs = yaml.safe_load((WORKFLOWS / "build-and-attest.yml").read_text(encoding="utf-8"))
    triggers = outputs.get("on", outputs.get(True))
    assert triggers["workflow_call"]["outputs"]["ci-templates-artifact"]["value"] == (
        "${{ jobs.ci-templates.outputs.artifact }}"
    )


def test_the_archive_is_attached_to_the_draft_release() -> None:
    jobs = _jobs("release.yml")
    job = jobs["ci-templates"]
    assert set(job["needs"]) == {"build", "github-release"}
    assert job["if"].startswith("${{ !cancelled() &&")
    assert "needs.github-release.result == 'success'" in job["if"]
    assert job["permissions"] == {"contents": "write"}
    _checkout, download, attach = job["steps"]
    assert download["with"]["name"] == "${{ needs.build.outputs.ci-templates-artifact }}"
    assert 'release_assets.py attach "$RELEASE_ID" "ci-templates/ci-templates-${GITHUB_REF_NAME#v}.tar.gz"' in attach["run"]
    assert [key for key, other in jobs.items() if "ci-templates" in (other.get("needs") or [])] == ["publish-release"]
    body = next(s["with"]["body"] for s in jobs["github-release"]["steps"] if s.get("name") == "Create release")
    assert "${{ needs.build.outputs.image-digest }}" in body
