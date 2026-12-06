"""Which packages a launch command fetches: npx, uvx and their relatives.

An MCP server entry, or a package.json script, names the package it runs as an
argument to a launcher. Reading that argument well takes the launcher's grammar,
and two scanners used to approximate it:

- The CVE pin table matched package names anywhere in a config's text, so a
  server *named* `n8n` read as the `n8n` package, a path such as
  `/opt/whatsapp-mcp/main.py` as `whatsapp-mcp`, and an image name as a version.
- AAK-SUPPLY-001 treated every argument that did not start with `-` as a
  package, so `--port 3000` reported the `3000`, the server URL in
  `npx -y mcp-remote@0.1.30 https://example.test/mcp` reported the URL,
  `uvx some-mcp-server==1.2.3` reported an exact pin (only `@` counted as a
  version), and `uvx --from x==1.0 x` reported both `x==1.0` and the command
  name. It also counted any text after `@` as a version, so `pkg@latest` and
  `pkg@^1` passed as pinned.

This module reads one invocation the way the launcher does: options first, with
the values of options that take one skipped, then the package. `npx -p a cmd` and
`uvx --from a cmd` name the package with an option, and the positional argument is
then a command, not a package. `uvx --with b` and repeated `-p` add packages. The
launcher also says which registry the package comes from (`npx` is npm, `uvx` is
PyPI), which a same-named package on the other registry needs.

.NET 10's `dnx` (and `dotnet tool exec`, which it runs) fetches a NuGet tool
package and runs it, the launch NuGet.org prints for an MCP server
(`dnx Contoso.SampleMcpServer@0.0.1-beta --yes`). Its grammar differs from the
others (`_dnx`): its options may follow the package, and a version can come from
`--version` as well as from `Package@version`.

`invocation_packages` reads the launcher at the head of an argv and nothing else,
which is what AAK-SUPPLY-001 judges with `pin_problem`. `launched_packages` scans
a whole token list for every launcher in it, so a launcher behind a shell
(`cmd /c npx -y pkg`, `bash -c "npx -y pkg"`) or nested in another server's
arguments (`supergateway --stdio "npx -y pkg"`) is read too:
a token no launcher consumed that holds whitespace is split as a shell line and
scanned, and a control operator (`&&`, `;`, `|`) ends the invocation it follows.
That is what the CVE pin table reads, where a missed launch is a missed
vulnerable version.
"""

from __future__ import annotations

import functools
import itertools
import re
from dataclasses import dataclass

from agent_audit_kit.redaction import is_secret_option
from agent_audit_kit.scanners._versions import is_exact_version
from agent_audit_kit.versioning import nuget_order


@dataclass(frozen=True)
class Launched:
    """One package spec a launcher fetches."""

    ecosystem: str      # "js" (npm registry), "py" (PyPI) or "nuget" (`dnx`)
    spec: str           # as written: `pkg@1.2.3`, `pkg==1.2.3`, `github:o/r#sha`
    launcher: str       # `npx`, `uvx`, `uv tool run`, `pnpm dlx`, `dnx`, ...
    extra: bool = False  # an added package (`uvx --with`), not the launched one
    # The version an option names, when the spec carries none: dnx's
    # `--version 1.2.3`. Empty for every other launcher.
    version: str = ""


@dataclass(frozen=True)
class PackageSpec:
    """A package spec split into its name and its version text."""

    kind: str       # "registry", "vcs" (git or a URL) or "local" (a path)
    name: str       # registry name; empty for vcs and local
    version: str    # version text as written; empty when none is stated
    dialect: str    # how to read `version`: "npm", "pep440" or "nuget"


# How deep `launched_packages` follows a command line inside an argument.
_MAX_NESTING = 4
_CONTROL = frozenset({"&&", "||", ";", "|", "&", "(", ")", ";;", "|&", ">", ">>", "<", "<<"})

# Options that take a value, per launcher family. An option missing from these
# tables is read as a flag; `--opt=value` carries its value either way. A
# credential option (`--api-key`, `--token`) takes the next argument under any
# launcher, so a key is never read as the package and quoted into a finding.
_JS_VALUE_OPTIONS = frozenset({
    "-p", "--package", "-c", "--call", "--registry", "--cache", "--prefix",
    "--userconfig", "--node-options", "-w", "--workspace", "--loglevel",
    "--script-shell", "--shell", "--reporter", "--allow-build",
})
_JS_PACKAGE_OPTIONS = frozenset({"-p", "--package"})
_NO_OPTIONS: frozenset[str] = frozenset()
_PY_VALUE_OPTIONS = frozenset({
    "--from", "--with", "-w", "--with-editable", "--with-requirements",
    "--with-executables-from", "--python", "-p", "--index", "--default-index",
    "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--env-file",
    "--directory", "--project", "--config-file", "--cache-dir", "--refresh-package",
    "--upgrade-package", "-P", "--reinstall-package", "--no-binary-package",
    "--no-build-package", "--index-strategy", "--keyring-provider", "--resolution",
    "--prerelease", "--exclude-newer", "--exclude-newer-package", "--link-mode",
    "--color", "--build-constraints", "-b", "--constraints", "-c", "--overrides",
    "--python-preference", "--python-platform", "--torch-backend",
    "--allow-insecure-host", "--config-setting", "-C", "--spec", "--pip-args",
    "--suffix", "--group", "--extra", "--only-group", "--no-group", "--package",
})
# Options naming the package to launch (the positional is then a command), and
# options adding one more package to the environment.
_PY_PACKAGE_OPTIONS = frozenset({"--from", "--spec"})
_PY_EXTRA_OPTIONS = frozenset({"--with", "-w"})
# `uv` global options that may come before its subcommand (`uv --directory x run`).
_UV_GLOBAL_VALUE_OPTIONS = frozenset({
    "--directory", "--project", "--config-file", "--cache-dir", "--color",
    "--python", "-p", "--allow-insecure-host",
})
# dnx's options that take a value: those of `dotnet tool exec`
# (`ToolExecuteCommandDefinitionBase` in dotnet/sdk, and the options page,
# learn.microsoft.com/dotnet/core/tools/dotnet-tool-exec), whose synopsis also
# lists `-a|--arch` and `--framework`. `--yes`/`-y`, `--prerelease`,
# `--allow-roll-forward`, `--disable-parallel`, `--ignore-failed-sources`,
# `--no-cache` and `--no-http-cache` take none; `--interactive` takes an optional
# `true` or `false`.
_DNX_VALUE_OPTIONS = frozenset({
    "--version", "--source", "--add-source", "--configfile", "-v", "--verbosity",
    "-a", "--arch", "--framework",
})
_DNX_OPTIONAL_BOOL = "--interactive"
# The first words of every launcher `_launch_at` reads. dnx reads its options
# after the package too, and a scan for them stops at one of these, so a command
# line of many nested launches is read in one pass rather than once per launch.
_LAUNCHER_WORDS = frozenset({
    "npx", "bunx", "pnpx", "npm", "pnpm", "yarn", "bun", "uvx", "pipx", "uv", "dnx", "dotnet",
})

_COMMIT_SHA_RE = re.compile(r"[0-9a-fA-F]{7,40}")
_WINDOWS_DRIVE_RE = re.compile(r"[A-Za-z]:[\\/]")
_VCS_PREFIXES = (
    "git+", "git://", "git@", "ssh://", "http://", "https://", "github:", "gitlab:",
    "bitbucket:", "gist:",
)
_LOCAL_PREFIXES = ("/", "./", "../", "~", ".\\", "..\\", "file:", "link:", "workspace:", "portal:")
# A PEP 508 name, then an optional `[extras]`, then whatever follows.
_PY_NAME_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?")


def basename(command: str) -> str:
    """`/usr/local/bin/npx` and `C:\\tools\\npx.cmd` are both `npx`."""
    name = re.split(r"[\\/]", command.strip())[-1]
    lowered = name.lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if lowered.endswith(suffix):
            return name[: -len(suffix)]
    return name


def shell_tokens(line: str) -> list[str]:
    """Split a shell command line into words and control operators.

    `#` is not a comment here: it opens the commit fragment of
    `github:org/repo#sha`. An unbalanced quote, or a backslash with nothing
    after it, falls back to whitespace.

    This is `shlex.shlex(line, posix=True, punctuation_chars=True)` with
    `whitespace_split` on and no comment characters, which it used to call;
    `shell_words` says why it no longer does.
    """
    return shell_words(line, punctuation="();<>|&", whitespace=" \t\r\n", commenters="")


def shell_words(line: str, *, punctuation: str, whitespace: str, commenters: str) -> list[str]:
    """Split `line` exactly as a posix shlex lexer with `whitespace_split` on would.

    That is `shlex.shlex(line, posix=True, punctuation_chars=punctuation)` with
    its `whitespace` and `commenters` set to these, falling back to
    `line.split()` where shlex raises (an unclosed quote, or a backslash with
    nothing after it), as both callers did. `tests/test_shell_tokens.py` checks
    both callers' settings against shlex itself.

    shlex grows each token one character at a time, `self.token += nextchar` on
    an attribute, which CPython cannot extend in place, so a word of n
    characters cost about n squared: a package.json script of one 1 MB word
    took 11 s to read, the CVE pin table reads package.json scripts and MCP
    config arguments up to 2 MB, and hook_injection splits hook commands up to
    1 MB. This reads the same grammar in runs, found with regular expressions
    and joined once, so the cost grows with the length of the line. A length
    cut-over to `str.split()` would have been faster still, but then padding a
    line would change how a quoted or operator-glued word splits.

    Args:
        line: The text to split.
        punctuation: shlex's `punctuation_chars`; a run of them is one token.
        whitespace: shlex's `whitespace`.
        commenters: shlex's `commenters`; one starts a comment that runs
            through the next newline, outside quotes.

    Returns:
        The tokens, with quotes removed and escapes applied.
    """
    tokens = _shell_split(line, _shell_syntax(punctuation, whitespace, commenters))
    return line.split() if tokens is None else tokens


@dataclass(frozen=True)
class _ShellSyntax:
    """A lexer's character classes, with the patterns that find their runs."""

    whitespace: frozenset[str]
    punctuation: frozenset[str]
    commenters: frozenset[str]
    blank_run: re.Pattern[str]
    operator_run: re.Pattern[str]
    word_stop: re.Pattern[str]


# shlex's quotes and escape in posix mode. The backslash escapes anything outside
# quotes, nothing inside single quotes, and only itself or `"` inside double
# quotes. Every character in none of the classes is part of a word.
_SHELL_QUOTES = "'\""
_SHELL_ESCAPE = "\\"
_SHELL_DOUBLE_QUOTE_STOP = re.compile(r'["\\]')


def _char_class(chars: str) -> str:
    """A pattern matching one of `chars`, or nothing when there are none."""
    return "[" + "".join(re.escape(c) for c in sorted(set(chars))) + "]" if chars else "(?!)"


@functools.lru_cache(maxsize=None)
def _shell_syntax(punctuation: str, whitespace: str, commenters: str) -> _ShellSyntax:
    """The syntax for one set of settings, built once.

    shlex settles a character that sits in two classes by the order of its
    checks, and this splitter does not, so overlapping classes are refused.
    """
    classes = (punctuation, whitespace, commenters, _SHELL_QUOTES, _SHELL_ESCAPE)
    for a, b in itertools.combinations(classes, 2):
        if set(a) & set(b):
            raise ValueError(f"shell syntax classes overlap: {sorted(set(a) & set(b))!r}")
    return _ShellSyntax(
        whitespace=frozenset(whitespace),
        punctuation=frozenset(punctuation),
        commenters=frozenset(commenters),
        blank_run=re.compile(_char_class(whitespace) + "+"),
        operator_run=re.compile(_char_class(punctuation) + "+"),
        word_stop=re.compile(_char_class("".join(classes))),
    )


def _comment_end(line: str, i: int) -> int:
    """The index after the newline that ends a comment at `i`, or the end.

    shlex reads the rest of the line, newline included, and drops it, so a
    newline that is punctuation is not a token after a comment.
    """
    newline = line.find("\n", i)
    return len(line) if newline == -1 else newline + 1


def _shell_split(line: str, syntax: _ShellSyntax) -> list[str] | None:
    """The tokens shlex gives for `line`, or None where shlex raises ValueError.

    A run of punctuation characters is one token (`&&`, `>&`, `);`). A word
    runs to the next whitespace, punctuation or comment character outside
    quotes, and an empty quoted word (`''`) is a token. A comment ends the word
    it is in and is dropped, through its newline. shlex raises "No closing
    quotation" for an unclosed quote and "No escaped character" for a
    backslash at the end, inside double quotes or out.
    """
    tokens: list[str] = []
    i, n = 0, len(line)
    while True:
        blanks = syntax.blank_run.match(line, i)
        if blanks:
            i = blanks.end()
        if i == n:
            return tokens
        if line[i] in syntax.commenters:
            i = _comment_end(line, i)
            continue
        operators = syntax.operator_run.match(line, i)
        if operators:
            tokens.append(operators.group())
            i = operators.end()
            continue
        parts: list[str] = []
        while i < n and line[i] not in syntax.whitespace and line[i] not in syntax.punctuation:
            char = line[i]
            if char in syntax.commenters:
                i = _comment_end(line, i)
                break
            if char == "\\":
                if i + 1 == n:
                    return None
                parts.append(line[i + 1])
                i += 2
            elif char == "'":
                end = line.find("'", i + 1)
                if end == -1:
                    return None
                parts.append(line[i + 1:end])
                i = end + 1
            elif char == '"':
                i = _double_quoted(line, i + 1, parts)
                if i == -1:
                    return None
            else:
                stop = syntax.word_stop.search(line, i)
                end = stop.start() if stop else n
                parts.append(line[i:end])
                i = end
        tokens.append("".join(parts))


def _double_quoted(line: str, i: int, parts: list[str]) -> int:
    """Read a double-quoted run that opened just before `i` into `parts`.

    Returns the index after the closing quote, or -1 where shlex raises. A
    backslash keeps itself unless a backslash or a double quote follows it.
    """
    n = len(line)
    while True:
        stop = _SHELL_DOUBLE_QUOTE_STOP.search(line, i)
        if stop is None:
            return -1
        j = stop.start()
        parts.append(line[i:j])
        if line[j] == '"':
            return j + 1
        if j + 1 == n:
            return -1
        escaped = line[j + 1]
        if escaped not in '\\"':
            parts.append("\\")
        parts.append(escaped)
        i = j + 2


def _option(token: str) -> tuple[str, str | None]:
    """(`--opt`, inline value or None) for `--opt=value`, `--opt` and `-o`."""
    if token.startswith("--") and "=" in token:
        name, _, value = token.partition("=")
        return name, value
    return token, None


def _parse(
    tokens: list[str],
    start: int,
    launcher: str,
    ecosystem: str,
    value_options: frozenset[str],
    package_options: frozenset[str],
    extra_options: frozenset[str],
    command_only: bool = False,
) -> tuple[list[Launched], int, int | None]:
    """Read one invocation from `tokens[start:]`.

    Returns the packages it fetches, the index just past the positional
    argument (the package, or the command when an option named the package), so
    the caller resumes scanning in that command's own arguments, and the index
    of that positional when it is a command the launcher runs rather than the
    package it fetches (`npx -p pkg cmd`, `uv run cmd`), else None.
    """
    found: list[Launched] = []
    named_by_option = False
    i, n = start, len(tokens)
    end_of_options = False
    while i < n:
        token = tokens[i]
        if token in _CONTROL:
            return found, i, None
        if not end_of_options and token == "--":
            end_of_options = True
            i += 1
            continue
        if not end_of_options and token.startswith("-") and token != "-":
            name, inline = _option(token)
            value: str | None = inline
            if inline is None and (name in value_options or is_secret_option(name)):
                value = tokens[i + 1] if i + 1 < n else None
                i += 1
            i += 1
            if value is None:
                continue
            if name in package_options:
                found.append(Launched(ecosystem, value, launcher))
                named_by_option = True
            elif name in extra_options:
                found.append(Launched(ecosystem, value, launcher, extra=True))
            continue
        if not (command_only or named_by_option):
            found.append(Launched(ecosystem, token, launcher))
            return found, i + 1, None
        return found, i + 1, i
    return found, i, None


def _uv_subcommand(tokens: list[str], start: int) -> tuple[str, int] | None:
    """(`run` or `tool run`, index after it) for `uv [globals] run|tool run`."""
    i, n = start, len(tokens)
    while i < n and tokens[i].startswith("-"):
        name, inline = _option(tokens[i])
        i += 2 if inline is None and name in _UV_GLOBAL_VALUE_OPTIONS else 1
    if i < n and tokens[i] == "run":
        return "uv run", i + 1
    if i + 1 < n and tokens[i] == "tool" and tokens[i + 1] == "run":
        return "uv tool run", i + 2
    return None


def _dnx_option(token: str) -> tuple[str, str | None]:
    """(`--opt`, inline value or None) for `--opt=value`, `--opt:value`, `-v:q`
    and a bare option; System.CommandLine, which dnx parses with, takes both."""
    cut = min((at for at in (token.find("="), token.find(":")) if at > 1), default=-1)
    if cut == -1:
        return token, None
    return token[:cut], token[cut + 1:]


def _dnx(tokens: list[str], start: int, launcher: str) -> tuple[list[Launched], int, int | None]:
    """Read one `dnx` (`dotnet tool exec`) invocation from `tokens[start:]`.

    The grammar is `dotnet tool exec`'s (learn.microsoft.com/dotnet/core/tools/
    dotnet-tool-exec, and `ToolExecuteCommandDefinitionBase` in dotnet/sdk): the
    first argument that is no option and no option's value is the package,
    `Package` or `Package@version`; later ones go to the tool. Options may come
    before or after it, as NuGet.org writes `["Pkg@1.0.0", "--yes"]`, up to `--`,
    after which everything is the tool's. `--version` names the version too;
    dnx refuses a launch that names one both ways, or names one beside
    `--prerelease`, and runs nothing, so such a launch fetches no package here.

    The scan for options stops at a control operator, at `--`, and, once the
    package is read, at the first word of another launcher (`_LAUNCHER_WORDS`),
    so a line of many launches is read in one pass. The index returned is just
    past the package, so the caller goes on reading the tool's arguments.
    """
    spec_at: int | None = None
    option_version: str | None = None
    prerelease = False
    i, n = start, len(tokens)
    while i < n:
        token = tokens[i]
        if token in _CONTROL or token == "--":
            break
        if spec_at is not None and basename(token).lower() in _LAUNCHER_WORDS:
            break
        if token.startswith("-") and token != "-":
            name, value = _dnx_option(token)
            if value is None and (name in _DNX_VALUE_OPTIONS or is_secret_option(name)):
                value = tokens[i + 1] if i + 1 < n else None
                i += 1
            elif value is None and name == _DNX_OPTIONAL_BOOL and i + 1 < n and tokens[i + 1].lower() in ("true", "false"):
                i += 1
            if name == "--version" and value is not None:
                option_version = value
            elif name == "--prerelease":
                prerelease = True
            i += 1
            continue
        if spec_at is None:
            spec_at = i
        i += 1
    if spec_at is None:
        return [], i, None
    spec = tokens[spec_at]
    stated = nuget_spec(spec).version
    if (stated and option_version) or (prerelease and (stated or option_version)):
        return [], spec_at + 1, None
    return [Launched("nuget", spec, launcher, version=option_version or "")], spec_at + 1, None


def _launch_at(tokens: list[str], i: int) -> tuple[list[Launched], int, int | None] | None:
    """Parse a launcher that starts at `tokens[i]`, or None when none does."""
    word = basename(tokens[i]).lower()
    nxt = tokens[i + 1].lower() if i + 1 < len(tokens) else ""
    if word == "dnx":
        return _dnx(tokens, i + 1, "dnx")
    if word == "dotnet" and nxt == "dnx":
        return _dnx(tokens, i + 2, "dotnet dnx")
    if word == "dotnet" and nxt == "tool" and i + 2 < len(tokens) and tokens[i + 2].lower() in ("exec", "execute"):
        return _dnx(tokens, i + 3, f"dotnet tool {tokens[i + 2].lower()}")
    js = (_JS_VALUE_OPTIONS, _JS_PACKAGE_OPTIONS, _NO_OPTIONS)
    py = (_PY_VALUE_OPTIONS, _PY_PACKAGE_OPTIONS, _PY_EXTRA_OPTIONS)
    if word in ("npx", "bunx", "pnpx"):
        return _parse(tokens, i + 1, word, "js", *js)
    if (word, nxt) in (("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x")):
        return _parse(tokens, i + 2, f"{word} {nxt}", "js", *js)
    if word == "uvx":
        return _parse(tokens, i + 1, "uvx", "py", *py)
    if (word, nxt) == ("pipx", "run"):
        return _parse(tokens, i + 2, "pipx run", "py", *py)
    if word == "uv":
        sub = _uv_subcommand(tokens, i + 1)
        if sub is None:
            return None
        launcher, start = sub
        if launcher == "uv run":
            # `uv run` runs a command or script from the project; only the
            # packages `--with` adds are fetched by this invocation.
            return _parse(tokens, start, launcher, "py", _PY_VALUE_OPTIONS,
                          _NO_OPTIONS, _PY_EXTRA_OPTIONS, command_only=True)
        return _parse(tokens, start, launcher, "py", *py)
    return None


def starts_with_launcher(tokens: list[str]) -> bool:
    """True when `tokens[0]` begins a launcher invocation this module reads."""
    return bool(tokens) and _launch_at(tokens, 0) is not None


def invocation_packages(tokens: list[str]) -> list[Launched]:
    """The packages the launcher at `tokens[0]` fetches, read as argv.

    No token is split as a shell line and no nested launcher is followed: this
    is exactly what the launcher itself receives when the MCP client spawns it.
    """
    if not tokens:
        return []
    hit = _launch_at(tokens, 0)
    return hit[0] if hit else []


def invocation(tokens: list[str]) -> tuple[list[Launched], list[str]]:
    """The packages the launcher at `tokens[0]` fetches, and the command it runs.

    The command is the argv after the packages when an option named them
    (`npx -p pkg sh ./x.sh`, `npm exec --package=pkg -- cmd`, `uvx --from pkg
    cmd`) or the launcher runs a command of the project's own (`uv run cmd`);
    it is empty when the positional argument is the package itself, whose own
    command runs (`npx pkg args`). Read as argv, as `invocation_packages` is.
    """
    hit = _launch_at(tokens, 0) if tokens else None
    if hit is None:
        return [], []
    packages, _resume, command_at = hit
    if command_at is None:
        return packages, []
    end = next((j for j in range(command_at, len(tokens)) if tokens[j] in _CONTROL), len(tokens))
    return packages, tokens[command_at:end]


def launched_packages(tokens: list[str], _depth: int = 0) -> list[Launched]:
    """Every package any launcher in `tokens` fetches, in order.

    A token a launcher consumes (an option value, the package) is read as one
    argv element, spaces and all: `uvx --from "name @ git+https://..." cmd`
    names one package. Any other token that holds whitespace is a command line
    (`bash -c "..."`, `supergateway --stdio "..."`) and is split and scanned in
    turn, to a fixed depth.
    """
    found: list[Launched] = []
    i = 0
    while i < len(tokens):
        hit = _launch_at(tokens, i)
        if hit is not None:
            packages, resume, _command_at = hit
            found.extend(packages)
            i = max(resume, i + 1)
            continue
        token = tokens[i]
        if _depth < _MAX_NESTING and any(c.isspace() for c in token):
            found.extend(launched_packages(shell_tokens(token), _depth + 1))
        i += 1
    return found


def _is_local(spec: str) -> bool:
    return spec.startswith(_LOCAL_PREFIXES) or bool(_WINDOWS_DRIVE_RE.match(spec))


def npm_spec(spec: str) -> PackageSpec:
    """Split an npm package spec: `@scope/name@range`, `name@tag`, `npm:x@1`."""
    text = spec.strip()
    if text.startswith("npm:"):
        text = text[4:]
    if _is_local(text):
        return PackageSpec("local", "", "", "npm")
    if text.startswith(_VCS_PREFIXES):
        return PackageSpec("vcs", "", text, "npm")
    if text.startswith("@"):
        slash = text.find("/")
        if slash == -1:
            return PackageSpec("registry", text, "", "npm")
        at = text.find("@", slash)
    else:
        at = text.find("@")
        head = text if at == -1 else text[:at]
        if "/" in head:
            # `owner/repo` and `owner/repo#ref` are GitHub shorthands.
            return PackageSpec("vcs", "", text, "npm")
    if at == -1:
        return PackageSpec("registry", text, "", "npm")
    return PackageSpec("registry", text[:at], text[at + 1:], "npm")


def py_spec(spec: str) -> PackageSpec:
    """Split a PyPI spec: `name[extra]==1.2`, `name@1.2` (uv), `name @ git+...`."""
    text = spec.strip()
    if _is_local(text):
        return PackageSpec("local", "", "", "pep440")
    if text.startswith(_VCS_PREFIXES):
        return PackageSpec("vcs", "", text, "pep440")
    m = _PY_NAME_RE.match(text)
    if not m:
        return PackageSpec("registry", "", "", "pep440")
    name, rest = m.group(1), text[m.end():].strip()
    if rest.startswith("["):
        # Extras written after a space: `litellm [proxy]==1.0`.
        close = rest.find("]")
        rest = rest[close + 1:].strip() if close != -1 else rest
    if rest.startswith("@"):
        target = rest[1:].strip()
        if target.startswith(_VCS_PREFIXES) or _is_local(target):
            return PackageSpec("vcs", name, target, "pep440")
        # uv's `name@1.2.3` and `name@latest`.
        if target and target[0].isdigit():
            return PackageSpec("registry", name, "==" + target, "pep440")
        return PackageSpec("registry", name, target, "pep440")
    rest = rest.split(";", 1)[0].strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    return PackageSpec("registry", name, rest, "pep440")


def nuget_spec(spec: str) -> PackageSpec:
    """Split a dnx package argument, `Package` or `Package@version`.

    dnx splits at `@` and reads the first two parts (`ParsePackageIdentityWithVersionSeparator`
    in dotnet/sdk), so the version is the text between the first `@` and any second
    one. A path or a URL is no package id a NuGet feed serves; dnx refuses it, and
    it is "local" here, never judged.
    """
    text = spec.strip()
    if _is_local(text) or text.startswith(_VCS_PREFIXES):
        return PackageSpec("local", "", "", "nuget")
    name, _, rest = text.partition("@")
    return PackageSpec("registry", name, rest.split("@", 1)[0].strip(), "nuget")


def nuget_exact(version: str) -> str | None:
    """The one NuGet version a dnx launch pins, or None for a range, a floating
    version or none.

    dnx reads a bare version as exactly that release (`1.2.3`, `1.2.3.4`,
    `1.0.0-beta`; `VersionRangeUtilities.GetVersionRange` in dotnet/sdk turns it
    into `[1.2.3]`), and `[1.2.3]` the same; `1.*`, `[1.0,2.0)` and `(,2.0]`
    admit more than one.
    """
    text = version.strip()
    if text.startswith("[") and text.endswith("]") and "," not in text:
        text = text[1:-1].strip()
    return text if nuget_order(text) is not None else None


def _vcs_pinned(target: str, dialect: str) -> bool:
    """A git reference is pinned when its ref is a full or short commit SHA.

    npm puts the ref in the fragment (`github:org/repo#<sha>`, `#commit=<sha>`);
    pip puts it after the last `@` of the URL path and keeps the fragment for
    `#egg=` (`git+https://host/repo.git@<sha>#egg=name`).
    """
    ref = ""
    if dialect == "npm":
        if "#" in target:
            ref = target.rsplit("#", 1)[1].split("&", 1)[0]
            if ref.startswith("commit="):
                ref = ref[len("commit="):]
    else:
        path = target.split("#", 1)[0].split("://", 1)[-1]
        if "@" in path:
            ref = path.rsplit("@", 1)[1]
    return bool(_COMMIT_SHA_RE.fullmatch(ref))


def _unpinned_label(version: str) -> str:
    if version in ("*", "x", "X") or version[:1] in "^~<>=!" or version[:1].isdigit():
        return f"version range `{version}`"
    return f"floating tag `{version}`"


def is_registry_spec(ecosystem: str | None, spec: str) -> bool:
    """Does a launch of `spec` fetch from the registry, not a git URL or a path?
    An empty spec (a declaration that names only the package) counts as one.
    AAK-MALICIOUS-RELEASE-002 and AAK-KNOWN-VULN-003 judge only such launches."""
    if not spec:
        return True
    if ecosystem == "js":
        return npm_spec(spec).kind == "registry"
    if ecosystem == "nuget":
        return nuget_spec(spec).kind == "registry"
    return py_spec(spec).kind == "registry"


def _nuget_pin_problem(launched: Launched) -> str | None:
    """`pin_problem` for a dnx launch: `Pkg@1.2.3`, `Pkg --version 1.2.3` and
    `[1.2.3]` pin one release; a range, a floating version (`1.*`), `--prerelease`
    and no version do not. A range is quoted unless it holds a parenthesis, which
    would end the evidence's `(<problem>)` early (`launch_subject`)."""
    parts = nuget_spec(launched.spec)
    if parts.kind != "registry":
        return None
    version = parts.version or launched.version
    if not version:
        return "no version pin"
    if nuget_exact(version) is not None:
        return None
    label = "floating version" if "*" in version else "version range"
    problem = label if "(" in version or ")" in version else f"{label} `{version}`"
    return problem + (" given to `--version`" if not parts.version else "")


def pin_problem(launched: Launched) -> str | None:
    """Why `launched` is not pinned to one release, or None when it is.

    Pinned means an exact version (`pkg@1.2.3`, `pkg==1.2.3`, uv's `pkg@1.2.3`)
    or a commit (`github:org/repo#<sha>`, `git+https://...@<sha>`). A dist-tag
    (`@latest`), a range (`@^1`, `@~1.2`, `>=1`, `@1.x`), a wildcard and no
    version at all are not. A local path is not a fetch and is not judged. A
    dnx launch is judged in NuGet's terms (`_nuget_pin_problem`).
    """
    if launched.ecosystem == "nuget":
        return _nuget_pin_problem(launched)
    parts = npm_spec(launched.spec) if launched.ecosystem == "js" else py_spec(launched.spec)
    if parts.kind == "local":
        return None
    if parts.kind == "vcs":
        if _vcs_pinned(parts.version, parts.dialect):
            return None
        return "a git or URL reference without a commit"
    version = parts.version.strip()
    if not version:
        return "no version pin"
    if parts.dialect == "npm":
        exact = version[1:] if version.startswith("=") else version
        return None if is_exact_version(exact) else _unpinned_label(version)
    clauses = [c.strip() for c in version.split(",") if c.strip()]
    if len(clauses) == 1:
        for op in ("===", "=="):
            target = clauses[0][len(op):].strip()
            if clauses[0].startswith(op) and "*" not in target and target[:1].isdigit():
                return None
    return _unpinned_label(version)


# The ` (<problem>)` that closes `launch_evidence`. `pin_problem`'s wording holds
# no parenthesis, and `[^()]` ends each attempt at the next one, so the search is
# linear. A version echoed into a problem can hold one; that evidence gets no
# subject, and its finding is kept.
_LAUNCH_PROBLEM_RE = re.compile(r" \([^()]*\)\Z")


def launch_head(server: str, spec: str) -> str:
    """The `Server '<name>' arg: <spec>` head that names one launch in evidence."""
    return f"Server '{server}' arg: {spec}"


def launch_evidence(server: str, spec: str, problem: str) -> str:
    """The evidence of a finding on one package spec a server launches.

    AAK-SUPPLY-001 and AAK-MCP-007 both report an unpinned launch, and
    `engine.run_scan` drops AAK-MCP-007 where AAK-SUPPLY-001 reports the same
    one. It recognises the launch by the `Server '<name>' arg: <spec>` head
    (`launch_subject`), so both rules build their evidence here, where the
    format and its reader cannot drift apart.
    """
    return f"{launch_head(server, spec)} ({problem})"


def names_launch(evidence: str, subject: str) -> bool:
    """Does evidence that opens with a `launch_head` name the launch `subject`?

    AAK-MALICIOUS-RELEASE-002 opens its evidence with the head and goes on in
    prose, so `launch_subject` cannot read it back; the engine asks instead
    whether it starts with a subject AAK-SUPPLY-001 or AAK-MCP-007 reported. A
    spec is one shell word, so the space after the head ends it: the subject
    of `pkg` is not a prefix of the evidence on `pkg-two`.
    """
    return evidence.startswith(subject + " ")


def launch_subject(evidence: str) -> str | None:
    """The `Server '<name>' arg: <spec>` head of `launch_evidence` output.

    None for evidence without the closing `(<problem>)`; the engine then keeps
    the finding, so an unexpected format costs a duplicate, never a finding.
    """
    m = _LAUNCH_PROBLEM_RE.search(evidence)
    return evidence[: m.start()] if m else None


# ---- The image a container run starts ---------------------------------------
#
# An MCP server is often an image: `"command": "docker", "args": ["run", "-i",
# "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"]`. The image is
# the first argument after `run` that is not an option or an option's value, so
# reading it takes the runner's option grammar, as reading an npx package does.
# known_vulns_launch matched a launch row's image anywhere after `run`, which is
# enough to look a name up but not to say which argument is the image; this reads
# it by position, and both split a reference with `image_reference`.

CONTAINER_RUNNERS = frozenset({"docker", "podman"})
# Options before the subcommand that take a value (`docker --context prod run`).
_CONTAINER_GLOBAL_VALUE_OPTIONS = frozenset({
    "-c", "--context", "--connection", "-H", "--host", "-l", "--log-level", "--config",
    "--tlscacert", "--tlscert", "--tlskey", "--url", "--identity", "--root", "--runroot",
    "--storage-driver", "--storage-opt", "--cgroup-manager", "--events-backend", "--module",
    "--network-cmd-path", "--network-config-dir", "--runtime", "--runtime-flag", "--tmpdir",
    "--conmon", "--hooks-dir", "--ssh", "--volumepath", "--imagestore", "--db-backend",
    "--cdi-spec-dir", "--out",
})
_CONTAINER_GLOBAL_VALUE_SHORT = frozenset("cHl")
# `run` options that take a value, docker's and podman's. An option missing from
# this table is read as a flag, so its value would be read as the image.
_CONTAINER_RUN_VALUE_OPTIONS = frozenset({
    "-a", "--attach", "--add-host", "--annotation", "--arch", "--authfile", "--blkio-weight",
    "--blkio-weight-device", "--cap-add", "--cap-drop", "--cert-dir", "--cgroup-conf",
    "--cgroup-parent", "--cgroupns", "--cgroups", "--chrootdirs", "--cidfile", "--conmon-pidfile",
    "--cpu-count", "--cpu-percent", "--cpu-period", "--cpu-quota", "--cpu-rt-period",
    "--cpu-rt-runtime", "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems", "--creds",
    "--decryption-key", "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps",
    "--device-read-iops", "--device-write-bps", "--device-write-iops", "--dns", "--dns-opt",
    "--dns-option", "--dns-search", "--domainname", "--entrypoint", "-e", "--env", "--env-file",
    "--env-merge", "--expose", "--gidmap", "--gpus", "--group-add", "--group-entry", "--health-cmd",
    "--health-interval", "--health-log-destination", "--health-max-log-count",
    "--health-max-log-size", "--health-on-failure", "--health-retries", "--health-start-interval",
    "--health-start-period", "--health-startup-cmd", "--health-startup-interval",
    "--health-startup-retries", "--health-startup-success", "--health-startup-timeout",
    "--health-timeout", "-h", "--hostname", "--hostuser", "--image-volume", "--init-path",
    "--io-maxbandwidth", "--io-maxiops", "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory",
    "-l", "--label", "--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt",
    "--mac-address", "-m", "--memory", "--memory-reservation", "--memory-swap",
    "--memory-swappiness", "--mount", "--name", "--net", "--network", "--net-alias",
    "--network-alias", "--oom-score-adj", "--os", "--passwd-entry", "--personality", "--pid",
    "--pidfile", "--pids-limit", "--platform", "--pod", "--pod-id-file", "--preserve-fd",
    "--preserve-fds", "-p", "--publish", "--pull", "--rdt-class", "--requires", "--restart",
    "--retry", "--retry-delay", "--runtime", "--sdnotify", "--seccomp-policy", "--secret",
    "--security-opt", "--shm-size", "--shm-size-systemd", "--stop-signal", "--stop-timeout",
    "--storage-opt", "--subgidname", "--subuidname", "--sysctl", "--systemd", "--timeout",
    "--tmpfs", "--tz", "--uidmap", "--ulimit", "--umask", "--unsetenv", "-u", "--user", "--userns",
    "--uts", "--variant", "-v", "--volume", "--volume-driver", "--volumes-from", "-w", "--workdir",
})
_CONTAINER_RUN_VALUE_SHORT = frozenset("acehlmpuvw")
# podman's `--rootfs`: the positional argument is a root filesystem, not an image.
_ROOTFS = "--rootfs"
_SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")
# Any digest the OCI grammar allows (`algorithm:encoded`). Text after `@` that is not one
# (`@__IMAGE_DIGEST__`, a template's placeholder) is refused by the runner, so the line
# starts no image as written and is not judged.
_OCI_DIGEST_RE = re.compile(r"[a-z0-9]+(?:[+._-][a-z0-9]+)*:[A-Za-z0-9=_-]{32,}")
# How much of a tag or digest a problem quotes.
_SHOWN_REF = 128


@dataclass(frozen=True)
class ImageReference:
    """An image reference split as a registry splits it."""

    name: str           # `[registry[:port]/]repository`
    tag: str | None     # after the last `:` of the name part, None when there is none
    digest: str | None  # after `@`, None when there is no `@`


def image_reference(token: str) -> ImageReference | None:
    """The reference an argument names, or None for one that cannot be an image
    (empty, an option, text with spaces). A `:` before the last `/` is a registry
    port (`localhost:5000/mcp`), not a tag."""
    text = token.strip()
    if not text or text.startswith("-") or any(c.isspace() for c in text):
        return None
    name, at, digest = text.partition("@")
    tag: str | None = None
    slash, colon = name.rfind("/"), name.rfind(":")
    if colon > slash:
        name, tag = name[:colon], name[colon + 1:]
    return ImageReference(name, tag or None, digest if at else None)


def _first_positional(tokens: list[str], start: int, values: frozenset[str], short: frozenset[str]) -> int:
    """The index of the first argument from `start` that is no option and no
    option's value; `len(tokens)` when there is none. A short cluster (`-it`,
    `-eKEY=v`) takes the next argument when its first letter that takes a value
    ends it, as Go's flag parser reads one."""
    i, n = start, len(tokens)
    while i < n:
        token = tokens[i]
        if token == "--":
            return i + 1
        if not token.startswith("-") or token == "-":
            return i
        if token.startswith("--"):
            name, inline = _option(token)
            takes = inline is None and (name in values or is_secret_option(name))
        else:
            at = next((j for j in range(1, len(token)) if token[j] in short), None)
            takes = at == len(token) - 1
        i += 2 if takes else 1
    return n


def run_image(tokens: list[str]) -> str | None:
    """The image argument of `docker|podman [options] [container] run [options] IMAGE`,
    as written, or None for any other command: `exec`, `compose run`, `start`, a
    `run --rootfs`, or a `run` with no image."""
    if not tokens or basename(tokens[0]).lower() not in CONTAINER_RUNNERS:
        return None
    i = _first_positional(tokens, 1, _CONTAINER_GLOBAL_VALUE_OPTIONS, _CONTAINER_GLOBAL_VALUE_SHORT)
    if tokens[i:i + 2] == ["container", "run"]:
        i += 1
    if tokens[i:i + 1] != ["run"]:
        return None
    at = _first_positional(tokens, i + 1, _CONTAINER_RUN_VALUE_OPTIONS, _CONTAINER_RUN_VALUE_SHORT)
    if at >= len(tokens) or tokens[at] in _CONTROL:
        return None
    if any(t == _ROOTFS or t.startswith(_ROOTFS + "=") for t in tokens[i + 1:at]):
        return None
    return tokens[at]


def image_pin_problem(image: str) -> str | None:
    """Why `image` is not pinned to one build, or None when it is pinned by a
    sha256 digest (`repo@sha256:<64 hex>`, a tag before it allowed) or names no
    image this can read (text with a variable in it, `${input:image}`, or a
    digest no runner accepts, `@__IMAGE_DIGEST__`). A tag, `latest` or any
    other, can be moved to another build; a digest cannot."""
    ref = image_reference(image)
    if ref is None or "$" in image or "{" in image:
        return None
    if ref.digest is not None:
        if _SHA256_DIGEST_RE.fullmatch(ref.digest):
            return None
        if not _OCI_DIGEST_RE.fullmatch(ref.digest):
            return None
        return f"digest `{ref.digest[:_SHOWN_REF]}` is not a sha256 digest"
    if ref.tag is None:
        return "no tag or digest, so `latest`"
    if ref.tag.lower() == "latest":
        return f"floating tag `{ref.tag}`"
    return f"tag `{ref.tag[:_SHOWN_REF]}` without a sha256 digest"
