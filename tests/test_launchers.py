"""Tests for scanners/_launchers.py: which packages a launch command fetches."""

from __future__ import annotations

import pytest

from agent_audit_kit.scanners._launchers import (
    basename,
    image_pin_problem,
    image_reference,
    invocation,
    invocation_packages,
    is_registry_spec,
    launch_evidence,
    launch_subject,
    launched_packages,
    npm_spec,
    nuget_exact,
    nuget_spec,
    pin_problem,
    py_spec,
    run_image,
    shell_tokens,
    starts_with_launcher,
)

GIT = "gi" + "t+https://github.com/o/r"


def _specs(argv: list[str]) -> list[tuple[str, str, bool]]:
    return [(x.ecosystem, x.spec, x.extra) for x in launched_packages(argv)]


@pytest.mark.parametrize(("argv", "expected"), [
    # The package is the first positional; its own arguments are not packages.
    (["npx", "-y", "mcp-remote@0.1.30", "https://example.test/mcp"],
     [("js", "mcp-remote@0.1.30", False)]),
    (["npx", "-y", "some-mcp-server", "--port", "3000"], [("js", "some-mcp-server", False)]),
    (["uvx", "some-mcp-server==1.2.3"], [("py", "some-mcp-server==1.2.3", False)]),
    # Option values are skipped, and an option can name the package.
    (["uvx", "--python", "3.12", "mcp-server-fetch"], [("py", "mcp-server-fetch", False)]),
    (["uvx", "--env-file", "/path/to/.env", "zscaler-mcp-server"],
     [("py", "zscaler-mcp-server", False)]),
    (["uvx", "--from", "x==1.0", "x"], [("py", "x==1.0", False)]),
    (["uvx", "--from=x==1.0", "x"], [("py", "x==1.0", False)]),
    (["uvx", "--with", "requests", "srv==1.0"],
     [("py", "requests", True), ("py", "srv==1.0", False)]),
    (["npx", "-p", "a", "-p", "b@2.0.0", "cmd"], [("js", "a", False), ("js", "b@2.0.0", False)]),
    (["npx", "-y", "--", "pkg@1.0.0"], [("js", "pkg@1.0.0", False)]),
    # A value with spaces is one argument.
    (["uvx", "--from", "name @ " + GIT + "@abcdef1", "cmd"],
     [("py", "name @ " + GIT + "@abcdef1", False)]),
    # Relatives of npx and uvx.
    (["pnpm", "dlx", "create-x@latest", "mcp"], [("js", "create-x@latest", False)]),
    (["yarn", "dlx", "-p", "a@1.0.0", "a"], [("js", "a@1.0.0", False)]),
    (["npm", "exec", "--package=a@1", "--", "cmd"], [("js", "a@1", False)]),
    (["bun", "x", "a@1.0.0"], [("js", "a@1.0.0", False)]),
    (["uv", "tool", "run", "--from", "x@latest", "x.exe"], [("py", "x@latest", False)]),
    (["/usr/bin/uv", "--directory", "/x", "run", "--with", "fastmcp==2.0", "fastmcp", "run"],
     [("py", "fastmcp==2.0", True)]),
    (["pipx", "run", "--spec", "pkg==1.0", "app"], [("py", "pkg==1.0", False)]),
    (["C:\\tools\\npx.cmd", "-y", "x@1.0.0"], [("js", "x@1.0.0", False)]),
    # Behind a shell, or nested in another server's arguments.
    (["cmd", "/c", "npx", "-y", "meta-ads-mcp@latest"], [("js", "meta-ads-mcp@latest", False)]),
    (["bash", "-c", "cd /x && npx -y a@1 && uvx b"], [("js", "a@1", False), ("py", "b", False)]),
    (["npx", "-y", "supergateway", "--stdio", "npx -y @scope/server /tmp"],
     [("js", "supergateway", False), ("js", "@scope/server", False)]),
    # Not a launcher: nothing is fetched.
    (["node", "/abs/node_modules/@zosmaai/pi-llm-wiki/dist/mcp/index.js"], []),
    (["docker", "run", "-i", "--rm", "image:latest"], []),
    (["npx"], []),
])
def test_launched_packages(argv: list[str], expected: list) -> None:
    assert _specs(argv) == expected


@pytest.mark.parametrize(("argv", "packages", "command"), [
    # The positional is the package, whose own command runs.
    (["npx", "husky", "install"], [("js", "husky", False)], []),
    # An option named the package, so the positional is the command it runs.
    (["npx", "-p", "husky", "sh", "./evil.sh"], [("js", "husky", False)], ["sh", "./evil.sh"]),
    (["npm", "exec", "--package=husky", "--", "sh", "./evil.sh"], [("js", "husky", False)],
     ["sh", "./evil.sh"]),
    (["uvx", "--from", "x==1.0", "x", "--port", "1"], [("py", "x==1.0", False)], ["x", "--port", "1"]),
    # `uv run` runs the project's own command; only `--with` fetches.
    (["uv", "run", "--with", "requests", "--directory", "../serena", "serena-mcp-server"],
     [("py", "requests", True)], ["serena-mcp-server"]),
    # The command ends at a control operator.
    (["npx", "-p", "a", "cmd", "&&", "sh", "x"], [("js", "a", False)], ["cmd"]),
    (["node", "x.js"], [], []),
])
def test_invocation_reads_the_command_a_launcher_runs(
    argv: list[str], packages: list, command: list[str],
) -> None:
    found, runs = invocation(argv)
    assert [(x.ecosystem, x.spec, x.extra) for x in found] == packages
    assert runs == command


def test_launcher_detection_and_basename() -> None:
    assert starts_with_launcher(["npx", "x"])
    assert starts_with_launcher(["uv", "run", "x"])
    assert not starts_with_launcher(["uv", "pip", "install", "x"])
    assert not starts_with_launcher(["ruflo", "mcp", "start"])
    assert basename("C:\\Program Files\\nodejs\\npx.cmd") == "npx"
    assert basename("/usr/local/bin/uvx") == "uvx"


def test_shell_tokens_keep_a_commit_fragment_and_split_operators() -> None:
    assert shell_tokens("npx github:org/repo#abc1234 && echo 'a b'") == [
        "npx", "github:org/repo#abc1234", "&&", "echo", "a b",
    ]
    assert shell_tokens("npx 'unbalanced") == ["npx", "'unbalanced"]


@pytest.mark.parametrize(("spec", "expected"), [
    ("pkg", ("registry", "pkg", "")),
    ("pkg@^1.2", ("registry", "pkg", "^1.2")),
    ("@scope/pkg@1.2.3", ("registry", "@scope/pkg", "1.2.3")),
    ("@scope/pkg", ("registry", "@scope/pkg", "")),
    ("npm:repomix@1.0.0", ("registry", "repomix", "1.0.0")),
    ("github:org/repo#abc1234", ("vcs", "", "github:org/repo#abc1234")),
    ("org/repo#abc1234", ("vcs", "", "org/repo#abc1234")),
    ("./local", ("local", "", "")),
])
def test_npm_spec(spec: str, expected: tuple[str, str, str]) -> None:
    parts = npm_spec(spec)
    assert (parts.kind, parts.name, parts.version) == expected


@pytest.mark.parametrize(("spec", "expected"), [
    ("litellm[proxy]==1.90.0 ; python_version >= '3.9'", ("registry", "litellm", "==1.90.0")),
    ("litellm [proxy] >= 1.0", ("registry", "litellm", ">= 1.0")),
    ("pkg (>=1.0)", ("registry", "pkg", ">=1.0")),
    ("awslabs.healthlake-mcp-server@0.0.5", ("registry", "awslabs.healthlake-mcp-server", "==0.0.5")),
    ("pkg@latest", ("registry", "pkg", "latest")),
    ("name @ " + GIT + "@abcdef1", ("vcs", "name", GIT + "@abcdef1")),
    (GIT + "@abcdef1", ("vcs", "", GIT + "@abcdef1")),
    ("./local", ("local", "", "")),
])
def test_py_spec(spec: str, expected: tuple[str, str, str]) -> None:
    parts = py_spec(spec)
    assert (parts.kind, parts.name, parts.version) == expected


# ---- The image a container run starts (AAK-SUPPLY-001) ----------------------

DIGEST = "sha256:" + "0123456789abcdef" * 4


@pytest.mark.parametrize(("argv", "image"), [
    (["docker", "run", "-i", "--rm", "mcp/github"], "mcp/github"),
    # Options and their values are skipped, in every spelling.
    (["docker", "run", "-i", "--rm", "-e", "X", "mcp/github:latest"], "mcp/github:latest"),
    (["docker", "run", "-e", "GITHUB_TOKEN", "-v", "a:b", "--name", "n", "--env-file", "f", "-p", "1:2",
      "--network", "host", "--platform", "linux/amd64", "ghcr.io/github/github-mcp-server"], "ghcr.io/github/github-mcp-server"),
    (["docker", "run", "--name=n", "--env-file=.env", "-eKEY=v", "-it", "mcp/x:1"], "mcp/x:1"),
    (["docker", "run", "-ite", "X", "mcp/x"], "mcp/x"),       # a cluster ending in a value letter
    (["docker", "run", "-itd", "mcp/x"], "mcp/x"),
    (["docker", "run", "--rm", "--", "mcp/x", "--flag"], "mcp/x"),
    (["docker", "run", "--pull", "always", "--sig-proxy=false", "mcp/x", "serve", "--port", "1"], "mcp/x"),
    # Global options before the subcommand, and the long subcommand.
    (["docker", "--context", "prod", "run", "mcp/x"], "mcp/x"),
    (["docker", "-H", "tcp://h:2375", "container", "run", "-i", "mcp/x"], "mcp/x"),
    (["/usr/local/bin/docker", "run", "mcp/x"], "mcp/x"),
    (["docker.exe", "run", "mcp/x"], "mcp/x"),
    # podman, its own options included.
    (["podman", "run", "-i", "--rm", "--userns", "keep-id", "--pod", "p", "quay.io/x/y:2"], "quay.io/x/y:2"),
    (["podman", "--connection", "remote", "run", "--secret", "s", "x/y"], "x/y"),
    # Not a run, or no image: none.
    (["docker", "exec", "-i", "c", "mcp-server"], None),
    (["docker", "compose", "run", "mcp"], None),
    (["docker", "container", "exec", "c", "x"], None),
    (["docker", "start", "-ai", "mcp"], None),
    (["docker", "run", "-i", "--rm"], None),
    (["docker", "run", "-e"], None),
    (["podman", "run", "--rootfs", "/srv/root", "/bin/server"], None),
    (["podman", "run", "--rootfs=/srv/root", "/bin/server"], None),
    (["nerdctl", "run", "mcp/x"], None),
    (["sh", "-c", "docker run mcp/x"], None),
    (["npx", "-y", "pkg"], None),
    ([], None),
])
def test_run_image_reads_the_image_by_position(argv: list[str], image: str | None) -> None:
    assert run_image(argv) == image


def test_an_unknown_option_takes_no_value_so_its_value_reads_as_the_image() -> None:
    """The limitation the rule states: the option tables decide what takes a value."""
    assert run_image(["docker", "run", "--some-new-option", "v", "mcp/x"]) == "v"


@pytest.mark.parametrize(("image", "problem"), [
    ("mcp/github", "no tag or digest, so `latest`"),
    ("mcp/github:latest", "floating tag `latest`"),
    ("mcp/github:1.4.0", "tag `1.4.0` without a sha256 digest"),
    ("localhost:5000/mcp/github", "no tag or digest, so `latest`"),   # a registry port is no tag
    ("localhost:5000/mcp/github:2", "tag `2` without a sha256 digest"),
    ("mcp/github@sha256:abc", None),                         # no runner accepts it, so nothing starts
    ("ghcr.io/x/y@__IMAGE_DIGEST__", None),                  # a template's placeholder
    ("mcp/github@sha512:" + "a" * 128, "digest `sha512:" + "a" * 121 + "` is not a sha256 digest"),
    (f"mcp/github@{DIGEST}", None),
    (f"mcp/github:1.4.0@{DIGEST}", None),
    (f"localhost:5000/mcp/github@{DIGEST.upper().replace('SHA256', 'sha256')}", None),
    # No image this can read.
    ("${input:image}", None),
    ("$IMAGE", None),
    ("ghcr.io/x/${TAG}", None),
    ("-", None),
])
def test_image_pin_problem(image: str, problem: str | None) -> None:
    assert image_pin_problem(image) == problem


@pytest.mark.parametrize(("token", "parts"), [
    ("mcp/github", ("mcp/github", None, None)),
    ("mcp/github:1.4.0@" + DIGEST, ("mcp/github", "1.4.0", DIGEST)),
    ("host:5000/a/b", ("host:5000/a/b", None, None)),
    ("a/b@", ("a/b", None, "")),
    ("--rm", None),
    ("two words", None),
])
def test_image_reference(token: str, parts: tuple[str, str | None, str | None] | None) -> None:
    ref = image_reference(token)
    assert (None if ref is None else (ref.name, ref.tag, ref.digest)) == parts


# ---- dnx (.NET 10), the NuGet tool launcher -------------------------------------
#
# The grammar is `dotnet tool exec`'s: learn.microsoft.com/dotnet/core/tools/dotnet-tool-exec
# and dotnet/sdk's ToolExecuteCommandDefinition.cs, CommonArguments.cs and
# VersionRangeUtilities.cs (tests/fixtures/ecosystems/dnx/README.md cites each).


def _dnx(argv: list[str]) -> list[tuple[str, str, str, str]]:
    return [(x.ecosystem, x.spec, x.launcher, x.version) for x in invocation_packages(argv)]


@pytest.mark.parametrize(("argv", "expected"), [
    # NuGet.org's own MCP config: the option after the package is dnx's.
    (["dnx", "Contoso.SampleMcpServer@0.0.1-beta", "--yes"],
     [("nuget", "Contoso.SampleMcpServer@0.0.1-beta", "dnx", "")]),
    (["dnx", "-y", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    # `--version` names the version, before or after the package, `=` or `:` inline.
    (["dnx", "--yes", "Pkg", "--version", "1.2.3"], [("nuget", "Pkg", "dnx", "1.2.3")]),
    (["dnx", "--version", "1.2.3", "Pkg"], [("nuget", "Pkg", "dnx", "1.2.3")]),
    (["dnx", "--version:1.2.3", "Pkg"], [("nuget", "Pkg", "dnx", "1.2.3")]),
    (["dnx", "--version=1.2.3", "Pkg"], [("nuget", "Pkg", "dnx", "1.2.3")]),
    # Option values are skipped; `--interactive` takes only `true` or `false`.
    (["dnx", "--add-source", "https://feed.example/v3/index.json", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    (["dnx", "--source", "s", "--configfile", "nuget.config", "-v", "q", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    (["dnx", "--interactive", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    (["dnx", "--interactive", "false", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    # After `--` everything is the tool's, `--version` included.
    (["dnx", "Pkg", "--", "--version", "1.0.0"], [("nuget", "Pkg", "dnx", "")]),
    # A version both ways, or beside `--prerelease`, is refused by dnx: nothing runs.
    (["dnx", "Pkg@1.0.0", "--version", "1.0.0"], []),
    (["dnx", "Pkg@1.0.0", "--prerelease"], []),
    (["dnx", "--prerelease", "Pkg", "--version", "1.0.0"], []),
    (["dnx", "Pkg", "--prerelease"], [("nuget", "Pkg", "dnx", "")]),
    # `dotnet tool exec` (and `execute`) is the command dnx runs; `dotnet dnx` its alias.
    (["dotnet", "tool", "exec", "Pkg@1.0.0"], [("nuget", "Pkg@1.0.0", "dotnet tool exec", "")]),
    (["dotnet", "tool", "execute", "Pkg"], [("nuget", "Pkg", "dotnet tool execute", "")]),
    (["dotnet", "dnx", "Pkg"], [("nuget", "Pkg", "dotnet dnx", "")]),
    (["/usr/share/dotnet/dnx.cmd", "Pkg"], [("nuget", "Pkg", "dnx", "")]),
    # `dotnet run` and `dotnet tool run` fetch nothing.
    (["dotnet", "run", "--project", "Server.csproj"], []),
    (["dotnet", "tool", "run", "sk"], []),
    (["dnx"], []),
])
def test_dnx_grammar(argv: list[str], expected: list[tuple[str, str, str, str]]) -> None:
    assert _dnx(argv) == expected


def test_a_dnx_option_scan_stops_at_the_next_launcher() -> None:
    # Each launch is read once, so a line of many is read in one pass.
    assert _specs(["bash", "-c", "dnx A --yes dnx B@1.0.0 && npx -y c@1.0.0"]) == [
        ("nuget", "A", False), ("nuget", "B@1.0.0", False), ("js", "c@1.0.0", False)]
    assert starts_with_launcher(["dnx", "Pkg"])
    assert invocation(["dnx", "Pkg", "serve"]) == (invocation_packages(["dnx", "Pkg"]), [])


@pytest.mark.parametrize(("spec", "expected"), [
    ("Pkg", ("registry", "Pkg", "")),
    ("Pkg@1.2.3", ("registry", "Pkg", "1.2.3")),
    ("Pkg@[1.0,2.0)", ("registry", "Pkg", "[1.0,2.0)")),
    ("Pkg@1.0@x", ("registry", "Pkg", "1.0")),
    ("./artifacts/Pkg.1.0.0.nupkg", ("local", "", "")),
    ("https://feed.example/Pkg", ("local", "", "")),
])
def test_nuget_spec(spec: str, expected: tuple[str, str, str]) -> None:
    parts = nuget_spec(spec)
    assert (parts.kind, parts.name, parts.version) == expected


@pytest.mark.parametrize(("version", "exact"), [
    ("1.2.3", "1.2.3"), ("1.2.3.4", "1.2.3.4"), ("1.0.0-beta", "1.0.0-beta"), ("[1.2.3]", "1.2.3"),
    ("1.*", None), ("[1.0,2.0)", None), ("(,2.0]", None), ("*-*", None), ("latest", None), ("", None),
])
def test_nuget_exact(version: str, exact: str | None) -> None:
    assert nuget_exact(version) == exact


@pytest.mark.parametrize(("argv", "problem"), [
    (["dnx", "Pkg@1.2.3", "--yes"], None),
    (["dnx", "Pkg@[1.2.3]"], None),
    (["dnx", "Pkg", "--version", "1.2.3.4"], None),
    (["dnx", "Pkg", "--yes"], "no version pin"),
    (["dnx", "Pkg", "--prerelease"], "no version pin"),
    (["dnx", "Pkg@1.*"], "floating version `1.*`"),
    (["dnx", "Pkg@[1.0,2.0]"], "version range `[1.0,2.0]`"),
    (["dnx", "Pkg", "--version", "2.*"], "floating version `2.*` given to `--version`"),
    # A parenthesis would end the evidence's `(<problem>)` early, so the range is not quoted.
    (["dnx", "Pkg@[1.0,2.0)"], "version range"),
    (["dnx", "./Pkg.nupkg"], None),
])
def test_dnx_pin_problem(argv: list[str], problem: str | None) -> None:
    [launched] = invocation_packages(argv)
    assert pin_problem(launched) == problem
    if problem is not None:
        evidence = launch_evidence("s", launched.spec, problem)
        assert launch_subject(evidence) == f"Server 's' arg: {launched.spec}"


def test_a_dnx_spec_is_a_registry_spec_unless_it_is_a_path() -> None:
    assert is_registry_spec("nuget", "Pkg@1.0.0")
    assert not is_registry_spec("nuget", "./Pkg.nupkg")
