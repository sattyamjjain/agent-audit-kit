"""Every install this repository runs itself is pinned the way OpenSSF Scorecard reads a pin.

Scorecard's Pinned-Dependencies check reads the shell in the workflows, the
Dockerfiles and the scripts. It counts `pip install` as pinned only with
`--require-hashes`, an editable install only with `--no-deps` from a local
path or a git URL at a full commit, and a plain install only of `.whl` files;
`npm install` never counts and `npm ci` always does; and a download piped into
an interpreter never does. CI, the image and the fuzz build used to run
`pip install -e .`, `pip install mkdocs`, `npm install` and the like, which
took whatever the registry served that day.

So each of them now installs a hash-pinned file from requirements/, compiled
with `uv pip compile --universal --generate-hashes` from the *.in file beside
it, and then the package itself with `--no-deps`; the npm tools install with
`npm ci` from a committed lockfile. The tests here hold that in place:

- the *.in files repeat pyproject.toml's dependencies (Dependabot recompiles a
  .txt from its .in alone), so they must not drift apart;
- each .txt is the compiled form of its .in: one pin per package for every
  Python and platform the file serves, inside the .in's range, every pin hashed;
- every install in the workflows, the Dockerfiles and the shell scripts is one
  Scorecard counts as pinned, read the way Scorecard reads it but stricter
  (quotes are taken off before a git URL is judged), with the one exemption
  named and explained below;
- the npm lockfiles name the versions their pins say, every package by
  integrity hash from the public registry.

Test fixtures, examples and benchmark inputs are left out: their unpinned
installs are what the scanner is tested on.
"""

from __future__ import annotations

import json
import re
import shlex
from collections import Counter
from pathlib import Path

import pytest
import yaml
from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

REPO = Path(__file__).resolve().parent.parent
REQUIREMENTS = REPO / "requirements"
WORKFLOWS = REPO / ".github" / "workflows"

# The files outside .github/workflows whose shell Scorecard reads and this
# repository runs: the image, the fuzz build and the Action bridge. The MDM and
# pre-commit installers are users' scripts that install nothing with pip or npm;
# they are read too, so one that starts to is held to the same rule.
DOCKERFILES = (REPO / "Dockerfile", REPO / ".clusterfuzzlite" / "Dockerfile")
SHELL_SCRIPTS = (
    REPO / "entrypoint.sh",
    REPO / ".clusterfuzzlite" / "build.sh",
    REPO / "scripts" / "install-pre-commit.sh",
    REPO / "deploy" / "mdm" / "jamf" / "aak-extension-attribute.sh",
    REPO / "deploy" / "mdm" / "kandji" / "aak-audit.sh",
)

# An install left unpinned on purpose: (file, the command as its words read
# with the quotes taken off) -> why. Scorecard does not read this one either
# (it takes `pip` followed by `install` only), but the exemption is stated
# rather than left to that blind spot.
EXEMPT = {
    (
        ".github/workflows/release.yml",
        "python -m pip --python $RUNNER_TEMP/sbom-env/bin/python install --quiet .",
    ): (
        "The release SBOM describes the package installed alone into an empty "
        "environment, with the runtime dependencies pip resolves for a user, so it "
        "resolves them as a user's install does."
    ),
}


def _toml(path: Path) -> dict:
    try:
        import tomllib
    except ModuleNotFoundError:  # 3.9 / 3.10, where the project ships tomli
        import tomli as tomllib  # type: ignore[no-redef]
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _norm(requirement: str) -> str:
    return re.sub(r"\s+", "", requirement).replace('"', "'")


def _in_lines(name: str) -> list[str]:
    text = (REQUIREMENTS / f"{name}.in").read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


# ---------------------------------------------------------------------------
# The *.in files and pyproject.toml
# ---------------------------------------------------------------------------


def _expected_in_files() -> dict[str, list[str]]:
    project = _toml(REPO / "pyproject.toml")["project"]
    deps = list(project["dependencies"])
    extras = project["optional-dependencies"]
    dev_self = [d for d in extras["dev"] if canonicalize_name(Requirement(d).name) == "agent-audit-kit"]
    named: list[str] = []
    for line in dev_self:
        for extra in sorted(Requirement(line).extras):
            named += extras[extra]
    dev_own = [d for d in extras["dev"] if d not in dev_self]
    return {
        "runtime": deps,
        "dev": deps + named + dev_own,
        "image": deps + extras["taint"],
        "verify": deps + extras["verify"],
        "docs": deps + ["mkdocs", "mkdocs-material"],
    }


@pytest.mark.parametrize("name", sorted(_expected_in_files()))
def test_each_in_file_states_what_pyproject_declares(name: str) -> None:
    """Dependabot recompiles a .txt from its .in alone, so a floor raised in
    pyproject.toml must be raised in the .in too, or CI tests a range the package
    no longer allows."""
    expected = Counter(_norm(r) for r in _expected_in_files()[name])
    found = Counter(_norm(r) for r in _in_lines(name))
    assert found == expected, (
        f"requirements/{name}.in differs from pyproject.toml: missing {sorted(expected - found)}, "
        f"extra {sorted(found - expected)}; edit the .in, then recompile its .txt (the .in says how)"
    )


def test_the_dev_file_takes_every_extra_the_dev_extra_names() -> None:
    project = _toml(REPO / "pyproject.toml")["project"]
    named = {
        extra
        for line in project["optional-dependencies"]["dev"]
        if canonicalize_name(Requirement(line).name) == "agent-audit-kit"
        for extra in Requirement(line).extras
    }
    assert {"taint", "verify", "pdf"} <= named, named


# ---------------------------------------------------------------------------
# The compiled *.txt files
# ---------------------------------------------------------------------------

_HEADER_RE = re.compile(
    r"\A# This file was autogenerated by uv via the following command:\n#    uv pip compile (?P<args>[^\n]*)\n"
)


def _compile_options(text: str) -> dict[str, str] | None:
    """The `uv pip compile` options a compiled file's header names, in any order
    (Dependabot writes them in its own when it recompiles): flag -> value, and
    the source file under "in"."""
    header = _HEADER_RE.match(text)
    if not header:
        return None
    options: dict[str, str] = {}
    words = shlex.split(header["args"])
    while words:
        word = words.pop(0)
        if word.startswith("--"):
            flag, _, value = word.partition("=")
            if not value and flag in {"--python-version", "--output-file"} and words:
                value = words.pop(0)
            options[flag] = value
        else:
            options["in"] = word
    return options

_PLATFORMS = {
    "linux": {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix", "platform_machine": "x86_64"},
    "win32": {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt", "platform_machine": "AMD64"},
    "darwin": {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix", "platform_machine": "arm64"},
}


def _ci_pythons() -> list[str]:
    doc = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    return [str(v) for v in doc["jobs"]["test"]["strategy"]["matrix"]["python-version"]]


def _pins(name: str) -> list[tuple[Requirement, list[str]]]:
    """(the pin, its hashes) for each entry of requirements/<name>.txt."""
    text = (REQUIREMENTS / f"{name}.txt").read_text(encoding="utf-8").replace("\\\n", " ")
    out = []
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        spec, *hashes = line.split(" --hash=")
        out.append((Requirement(spec.strip()), [h.strip() for h in hashes]))
    return out


def _environment(python: str, platform: str) -> dict[str, str]:
    return {
        "python_version": python,
        "python_full_version": f"{python}.0",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
        "implementation_version": f"{python}.0",
        "platform_release": "",
        "platform_version": "",
        **_PLATFORMS[platform],
    }


def _applies(marker: Marker | None, env: dict[str, str]) -> bool:
    return marker is None or marker.evaluate(env)


def _compiled_names() -> list[str]:
    return sorted(p.stem for p in REQUIREMENTS.glob("*.txt"))


def test_every_in_file_has_its_txt_and_back() -> None:
    assert sorted(p.stem for p in REQUIREMENTS.glob("*.in")) == _compiled_names()
    assert [p.name for p in REQUIREMENTS.iterdir() if p.suffix not in {".in", ".txt"}] == []


@pytest.mark.parametrize("name", _compiled_names())
def test_each_txt_is_its_in_compiled_with_hashes(name: str) -> None:
    text = (REQUIREMENTS / f"{name}.txt").read_text(encoding="utf-8")
    options = _compile_options(text) or {}
    assert (
        Path(options.get("--output-file", "")).name == f"{name}.txt"
        and Path(options.get("in", "")).name == f"{name}.in"
        and "--universal" in options
        and "--generate-hashes" in options
        and re.fullmatch(r"3\.\d+", options.get("--python-version", ""))
    ), (
        f"requirements/{name}.txt is not `uv pip compile --universal --python-version 3.X "
        f"--generate-hashes --output-file {name}.txt {name}.in` output (Dependabot reruns the "
        f"options its header names, so the header is part of the pin): {options}"
    )
    pins = _pins(name)
    assert pins
    for pin, hashes in pins:
        assert len(pin.specifier) == 1 and next(iter(pin.specifier)).operator == "==", pin
        assert hashes and all(re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes), pin

    floor = Version(options["--python-version"])
    pythons = [v for v in _ci_pythons() if Version(v) >= floor]
    assert pythons, (name, floor)
    wanted = [Requirement(line) for line in _in_lines(name)]
    for python in pythons:
        for platform in _PLATFORMS:
            env = _environment(python, platform)
            for req in wanted:
                if not _applies(req.marker, env):
                    continue
                chosen = [
                    pin for pin, _ in pins
                    if canonicalize_name(pin.name) == canonicalize_name(req.name) and _applies(pin.marker, env)
                ]
                assert len(chosen) == 1, (
                    f"requirements/{name}.txt pins {req.name} {len(chosen)} times for Python {python} "
                    f"on {platform}; recompile it from {name}.in"
                )
                version = next(iter(chosen[0].specifier)).version
                assert req.specifier.contains(version, prereleases=True), (
                    f"requirements/{name}.txt pins {req.name}=={version} for Python {python} on "
                    f"{platform}, outside {name}.in's {req}; recompile it"
                )


def test_the_pypi_attestations_pin_is_the_release_workflows() -> None:
    doc = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    pinned = next(
        job["env"]["PYPI_ATTESTATIONS_VERSION"]
        for job in doc["jobs"].values()
        if "PYPI_ATTESTATIONS_VERSION" in (job.get("env") or {})
    )
    assert _in_lines("pypi-attestations") == [f"pypi-attestations=={pinned}"]
    versions = {
        next(iter(pin.specifier)).version
        for pin, _ in _pins("pypi-attestations")
        if canonicalize_name(pin.name) == "pypi-attestations"
    }
    assert versions == {pinned}


def test_the_skills_ref_file_names_the_commit_the_workflow_installs() -> None:
    """skills-ref.in's lines are skills-ref's own dependencies at one commit; the
    workflow installs that commit, so a bump of it re-reads them."""
    workflow = (WORKFLOWS / "agent-plugin.yml").read_text(encoding="utf-8")
    commits = set(re.findall(r"agentskills/agentskills@([0-9a-f]{40})", workflow))
    assert len(commits) == 1, commits
    named = re.findall(r"\b[0-9a-f]{40}\b", (REQUIREMENTS / "skills-ref.in").read_text(encoding="utf-8"))
    assert named == list(commits), (named, commits)


# ---------------------------------------------------------------------------
# The installs the workflows, the Dockerfiles and the scripts run
# ---------------------------------------------------------------------------

_HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)(\w+)\1")
_SEPARATOR_CHARS = ";&|()<>\n"
_PREFIX_WORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "time", "sudo", "exec", "command", "{"}
_INTERPRETERS = re.compile(r"(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php|pwsh|powershell")
_PIP_VALUE_OPTIONS = {
    "-r", "--requirement", "-c", "--constraint", "--src", "-t", "--target", "--prefix", "--root",
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--python", "--cache-dir",
    "--platform", "--python-version", "--implementation", "--abi", "--report", "--log",
    "--progress-bar", "--trusted-host", "--cert", "--client-cert", "--proxy", "--timeout",
    "--retries", "--exists-action", "--use-feature", "--use-deprecated", "--upgrade-strategy",
}
_PINNED_GIT_SOURCE = re.compile(r"^git(\+(https?|ssh|git))?://.*(\.git)?@[a-fA-F0-9]{40}(#egg=.*)?$")


def _drop_heredoc_bodies(script: str) -> str:
    """A heredoc's body is data, not commands (and its quotes need not pair)."""
    out: list[str] = []
    ending: str | None = None
    for line in script.splitlines():
        if ending is not None:
            if line.strip() == ending:
                ending = None
            continue
        out.append(line)
        m = None if line.lstrip().startswith("#") else _HEREDOC_RE.search(line)
        if m:
            ending = m.group(2)
    return "\n".join(out)


def _strip_comments(text: str) -> str:
    """The text with its shell comments taken out: a `#` that starts a word
    outside quotes, to the end of its line (a comment's apostrophe pairs with
    nothing)."""
    out: list[str] = []
    quote = ""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and quote != "'" and i + 1 < n:
            out.append(text[i: i + 2])
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&()"):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _pipelines(script: str) -> list[list[list[str]]]:
    """The script's commands as words (quotes taken off), grouped into pipelines.

    Shell is read the way Scorecard's parser splits it: a newline, `;`, `&&`,
    `||`, `&` and the brackets of `$(...)` end a command, and `|` joins two into
    one pipeline. Comments and heredoc bodies are dropped first.
    """
    text = _strip_comments(_drop_heredoc_bodies(script)).replace("\\\n", " ")
    lexer = shlex.shlex(text, posix=True, punctuation_chars=_SEPARATOR_CHARS)
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    pipelines: list[list[list[str]]] = [[[]]]
    for word in lexer:
        if word and all(c in _SEPARATOR_CHARS for c in word):
            if word in {"|", "|&"}:
                pipelines[-1].append([])
            else:
                pipelines.append([[]])
            continue
        command = pipelines[-1][-1]
        if not command and (word in _PREFIX_WORDS or re.fullmatch(r"[A-Za-z_]\w*=.*", word)):
            continue
        command.append(word)
    return [[c for c in p if c] for p in pipelines if any(p)]


def _scripts() -> list[tuple[str, str]]:
    """(where, shell text) for every script this repository runs."""
    out: list[tuple[str, str]] = []
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        for job_id, job in (doc.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                if "run" in step:
                    out.append((workflow.relative_to(REPO).as_posix(), str(step["run"])))
    for dockerfile in DOCKERFILES:
        text = dockerfile.read_text(encoding="utf-8").replace("\\\n", " ")
        for line in text.splitlines():
            if re.match(r"\s*RUN\s", line, re.I):
                out.append((dockerfile.relative_to(REPO).as_posix(), re.sub(r"^\s*RUN\s+", "", line, flags=re.I)))
    for script in SHELL_SCRIPTS:
        out.append((script.relative_to(REPO).as_posix(), script.read_text(encoding="utf-8")))
    return out


def _pip_install_args(words: list[str]) -> list[str] | None:
    """The arguments after `install` when `words` is a pip install, else None."""
    name = Path(words[0]).name.lower().removesuffix(".exe")
    if re.fullmatch(r"pip3?(\.\d+)?", name):
        rest = words[1:]
    elif re.fullmatch(r"python[\d.]*|py", name) and "-m" in words:
        at = words.index("-m")
        if words[at + 1: at + 2] != ["pip"]:
            return None
        rest = words[at + 2:]
    else:
        return None
    while rest and rest[0].startswith("-"):
        rest = rest[2:] if rest[0] in _PIP_VALUE_OPTIONS else rest[1:]
    return rest[1:] if rest and rest[0] == "install" else None


def _pip_install_pinned(args: list[str]) -> bool:
    """Scorecard's reading of a pip install (isUnpinnedPipInstall), on unquoted words."""
    if "--require-hashes" in args:
        return True
    editable = False
    sources: list[str] = []
    packages: list[str] = []
    skip = False
    for word in args:
        if skip:
            skip = False
            continue
        if word in {"-e", "--editable"}:
            editable = True
            continue
        if word in _PIP_VALUE_OPTIONS:
            skip = True
            continue
        if word.startswith("-"):
            continue
        (sources if editable else packages).append(word)
    if editable:
        local_or_pinned = all(
            not re.match(r"^(git|svn|hg|bzr)", s) or _PINNED_GIT_SOURCE.match(s) for s in sources
        )
        return "--no-deps" in args and local_or_pinned
    # Stricter than Scorecard twice over: a wheel installed with its dependencies
    # pulls them unpinned, and Scorecard drops a word with a variable in it, so
    # `pip install "dist/x-${V}.whl"` reads to it as a bare, unpinned install.
    return (
        "--no-deps" in args
        and bool(packages)
        and all(p.endswith(".whl") and "$" not in p for p in packages)
    )


def _requirement_files(args: list[str]) -> list[str]:
    return [args[i + 1] for i, w in enumerate(args[:-1]) if w in {"-r", "--requirement"}]


def _unpinned() -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for where, script in _scripts():
        for pipeline in _pipelines(script):
            for i, words in enumerate(pipeline):
                shown = " ".join(words)
                tool = Path(words[0]).name.lower()
                pip_args = _pip_install_args(words)
                if pip_args is not None and not _pip_install_pinned(pip_args):
                    found.append((where, shown, "pip install without hashes"))
                if tool == "npm" and {"install", "i", "install-test", "update"} & set(words) and "ci" not in words:
                    found.append((where, shown, "npm install (only `npm ci` installs what a lockfile pins)"))
                if tool == "npx" and "--no-install" not in words:
                    found.append((where, shown, "npx without --no-install fetches what it does not find"))
                if tool in {"curl", "wget"} and any(
                    _INTERPRETERS.fullmatch(Path(later[0]).name.lower()) for later in pipeline[i + 1:]
                ):
                    found.append((where, shown, "a download piped into an interpreter"))
    return found


def test_the_shell_reader_sees_the_installs_it_should() -> None:
    """The reader itself, on the shapes this file relies on."""
    script = (
        "set -e\n"
        "# pip install ignored-in-a-comment\n"
        "echo 'pip install also-ignored'\n"
        "python -m pip install --upgrade pip && pip install -e .\n"
        "if aak-env/bin/pip install --require-hashes \\\n    -r reqs.txt; then :; fi\n"
        "ROWS=$(curl -fsSL https://x || true)\n"
        "curl -fsSL https://x | python3 -c 'import sys'\n"
        "cat <<'EOF'\npip install inside-a-heredoc\nEOF\n"
        'npm install --prefix "$D" pkg@1 # trailing comment\n'
    )
    commands = [" ".join(c) for p in _pipelines(script) for c in p]
    assert "pip install ignored-in-a-comment" not in commands
    assert "echo pip install also-ignored" in commands
    assert "python -m pip install --upgrade pip" in commands and "pip install -e ." in commands
    assert "aak-env/bin/pip install --require-hashes -r reqs.txt" in commands
    assert not any("inside-a-heredoc" in c for c in commands)
    assert "npm install --prefix $D pkg@1" in commands
    piped = [p for p in _pipelines(script) if len(p) == 2]
    assert [[c[0] for c in p] for p in piped] == [["curl", "python3"]]

    def pinned(line: str) -> bool:
        args = _pip_install_args(shlex.split(line))
        assert args is not None, line
        return _pip_install_pinned(args)

    assert not pinned("python -m pip install --upgrade pip")
    assert not pinned("pip install -e .")
    assert not pinned("pip install .")
    assert not pinned("pip install --no-deps .")
    assert not pinned("pip install -r requirements/dev.txt")
    assert not pinned("pip install --no-deps -e git+https://github.com/o/r@main#egg=x")
    assert not pinned("pip install dist/x-1-py3-none-any.whl")
    assert not pinned('python -m pip install --quiet --no-deps "dist/x-${VERSION}-py3-none-any.whl"')
    assert pinned("pip install --require-hashes -r requirements/dev.txt")
    assert pinned("pip install --no-deps -e .")
    assert pinned("pip3 install --no-deps /tmp/w/*.whl")
    assert pinned(
        "python -m pip install --no-deps --src /s -e "
        '"git+https://github.com/o/r@' + "a" * 40 + '#egg=x&subdirectory=x"'
    )
    assert _pip_install_args(["pip", "--python", "/v/bin/python", "install", "."]) == ["."]
    assert _pip_install_args(["pip", "wheel", "--no-deps", "."]) is None


def test_every_install_the_repository_runs_is_pinned() -> None:
    found = _unpinned()
    unexpected = [f for f in found if (f[0], f[1]) not in EXEMPT]
    assert unexpected == [], "\n".join(f"{where}: `{shown}`: {why}" for where, shown, why in unexpected)
    # An exemption whose command is gone is stale, so it goes too.
    assert sorted({(f[0], f[1]) for f in found}) == sorted(EXEMPT)


def test_every_hashed_install_names_a_requirements_file_that_exists() -> None:
    named: set[str] = set()
    for where, script in _scripts():
        for pipeline in _pipelines(script):
            for words in pipeline:
                args = _pip_install_args(words)
                for file in _requirement_files(args or []):
                    if "requirements/" not in file:
                        continue
                    relative = file[file.index("requirements/"):]
                    assert (REPO / relative).is_file(), (where, file)
                    named.add(relative)
    assert named == {f"requirements/{n}.txt" for n in _compiled_names()}, (
        "every requirements/*.txt is installed somewhere, and nothing else is"
    )


@pytest.mark.parametrize(
    ("script", "ignore"),
    [
        ("Dockerfile", ".dockerignore"),
        (".clusterfuzzlite/build.sh", ".clusterfuzzlite/Dockerfile.dockerignore"),
    ],
)
def test_the_image_builds_see_the_requirements_files_they_install(script: str, ignore: str) -> None:
    """Both build contexts are allow-lists, so a requirements file the build
    installs must be let in by name, or the build fails on a missing file."""
    text = (REPO / script).read_text(encoding="utf-8")
    wanted = set(re.findall(r"-r (requirements/[\w-]+\.txt)", text))
    assert wanted
    lines = {line.strip() for line in (REPO / ignore).read_text(encoding="utf-8").splitlines()}
    assert {f"!{w}" for w in wanted} <= lines, (ignore, wanted)


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_every_base_image_is_pinned_by_digest(dockerfile: Path) -> None:
    froms = [line for line in dockerfile.read_text(encoding="utf-8").splitlines() if re.match(r"\s*FROM\s", line, re.I)]
    assert froms
    assert all(re.search(r"@sha256:[0-9a-f]{64}\b", line) for line in froms), froms


# ---------------------------------------------------------------------------
# The npm lockfiles
# ---------------------------------------------------------------------------

NPM_PROJECTS = (
    REPO / "vscode-extension",
    REPO / ".github" / "tools" / "claude-code",
    REPO / ".github" / "tools" / "pyodide",
)


@pytest.mark.parametrize("project", NPM_PROJECTS, ids=lambda p: p.relative_to(REPO).as_posix())
def test_each_npm_lockfile_matches_its_manifest_and_hashes_every_package(project: Path) -> None:
    manifest = json.loads((project / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((project / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["lockfileVersion"] == 3
    root = lock["packages"][""]
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        assert root.get(field, {}) == manifest.get(field, {}), (project.name, field)
    for where, entry in lock["packages"].items():
        if not where or entry.get("link"):
            continue
        assert entry["resolved"].startswith("https://registry.npmjs.org/"), (where, entry.get("resolved"))
        assert entry["integrity"].startswith("sha512-"), where


def _locked(project: Path, package: str) -> str:
    lock = json.loads((project / "package-lock.json").read_text(encoding="utf-8"))
    return str(lock["packages"][f"node_modules/{package}"]["version"])


def test_the_claude_code_lockfile_is_the_release_the_job_names() -> None:
    doc = yaml.safe_load((WORKFLOWS / "agent-plugin.yml").read_text(encoding="utf-8"))
    pinned = doc["jobs"]["claude-validate"]["env"]["CLAUDE_CODE_VERSION"]
    tool = REPO / ".github" / "tools" / "claude-code"
    manifest = json.loads((tool / "package.json").read_text(encoding="utf-8"))
    assert manifest["dependencies"] == {"@anthropic-ai/claude-code": pinned}
    assert _locked(tool, "@anthropic-ai/claude-code") == pinned


def test_the_pyodide_lockfile_is_the_release_the_page_pins() -> None:
    m = re.search(
        r'^PLAYGROUND_PYODIDE_VERSION = "([^"]+)"$',
        (REPO / "scripts" / "network_surfaces.py").read_text(encoding="utf-8"),
        re.M,
    )
    assert m
    tool = REPO / ".github" / "tools" / "pyodide"
    manifest = json.loads((tool / "package.json").read_text(encoding="utf-8"))
    assert manifest["dependencies"] == {"pyodide": m.group(1)}
    assert _locked(tool, "pyodide") == m.group(1)


def test_the_tool_lockfiles_reach_the_jobs_that_install_them() -> None:
    """Each job copies its tool's manifest and lockfile and runs `npm ci`, and a
    change to either runs the job."""
    for workflow, tool in (("agent-plugin.yml", "claude-code"), ("playground.yml", "pyodide")):
        text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
        assert f".github/tools/{tool}/package.json .github/tools/{tool}/package-lock.json" in text, workflow
        doc = yaml.safe_load(text)
        trigger = doc.get("on") or doc.get(True)
        for event in ("push", "pull_request"):
            assert f".github/tools/{tool}/**" in trigger[event]["paths"], (workflow, event)
