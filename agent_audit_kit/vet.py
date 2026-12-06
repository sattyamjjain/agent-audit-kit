"""`aak vet` and the MCP server's `aak_vet_install`: judge a package, a launch
command or a downloaded directory before it is installed.

There is no second matching path. A request becomes ordinary files in a private
temporary directory, and the same scanners a project scan runs read them:

- a launcher run (npx, bunx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx run,
  dnx) or a `docker run` / `podman run` becomes a server in `.mcp.json`
  (`{"command": <the launcher>, "args": [...]}`), which the MCP config, feed and
  pin rules read as they read any project's;
- an install verb (pip, pip3 and `python -m pip` install, uv add, uv pip
  install, pipx install; npm, pnpm, yarn and bun add) puts each package in
  `requirements.txt` or `package.json` `dependencies`, which the dependency,
  feed and advisory rules read;
- the command itself goes into a fenced block of a `SKILL.md`, which the skill
  install rules read (AAK-SKILL-INSTALL-*), for whatever the two files above
  miss.

`vet_package` writes only the manifest; `vet_dir` scans the directory as it is.
The findings kept are the supply-chain ones and AAK-SKILL-INSTALL-*, less the two
that describe the synthetic manifest rather than a package (AAK-SUPPLY-004, no
lockfile; AAK-SUPPLY-005, dependency count), and the MCP config rules every
synthetic launch would trip (AAK-MCP-005, AAK-MCP-ATTEST-001) are dropped with
the rest of their category. A CRITICAL or HIGH finding blocks, a MEDIUM one
warns, anything else is ok, and ok means no entry in the offline feeds, never
proof of safety. A scanner that did not finish makes an ok a warn.

Nothing here runs the command, reads the network (the server-card fetch is off
for the length of a vet) or applies suppressions: a directory under review must
not be able to waive its own findings.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Category, Finding, ScanResult, Severity

__all__ = [
    "COMMAND_MAX_CHARS",
    "OK_NOTE",
    "VetError",
    "VetReason",
    "VetResult",
    "synthetic_files",
    "vet_command",
    "vet_dir",
    "vet_package",
]

#: The longest command `vet_command` reads, in characters (the MCP tool takes 4,096).
COMMAND_MAX_CHARS = 65_536

#: Always in `notes`.
OK_NOTE = "ok means no entry in the offline feeds, not proof of safety"

#: The server name each launch gets in the synthetic `.mcp.json` (then `-2`, `-3`, ...).
SERVER_NAME = "vetted-command"
#: The synthetic skill's directory, away from the root manifests so they are not its manifests.
SKILL_DIR = "vetted-skill"

#: Findings that describe the synthetic manifest, not a package in it.
_SYNTHETIC_ONLY = frozenset({"AAK-SUPPLY-004", "AAK-SUPPLY-005"})

#: How deep a quoted command inside a command (`sh -c "npx x"`) is followed.
_MAX_NESTING = 4

_REGISTRY = {"py": "PyPI", "js": "npm", "nuget": "NuGet", "oci": "oci"}


class VetError(ValueError):
    """A request `vet` cannot read: an empty or over-long command, a package spec in
    neither accepted form, a directory that is not one. `aak vet` exits 2."""


@dataclass(frozen=True)
class VetReason:
    """One finding behind a verdict."""

    rule_id: str
    severity: Severity
    package: str
    ecosystem: str
    version: str
    detail: str
    title: str
    file: str
    line: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "severity": self.severity.value,
            "package": self.package,
            "ecosystem": self.ecosystem,
            "version": self.version,
            "title": self.title,
            "detail": self.detail,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class VetResult:
    """A verdict, the reasons behind it, the feeds read and what to know about it."""

    verdict: str
    reasons: list[VetReason]
    feeds: dict[str, dict[str, str]]
    notes: list[str]
    complete: bool = True
    findings: list[Finding] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reasons": [r.to_dict() for r in self.reasons],
            "feeds": self.feeds,
            "notes": list(self.notes),
            "complete": self.complete,
        }

    def worst(self) -> Severity | None:
        """The most severe reason's severity, or None when there is none."""
        return max((r.severity for r in self.reasons), default=None)


# ---- From a command to synthetic files --------------------------------------------------


@dataclass(frozen=True)
class _Subject:
    """What one synthetic line stands for: a package or an image."""

    name: str
    ecosystem: str
    version: str


@dataclass
class _Plan:
    servers: list[tuple[list[str], list[_Subject]]] = field(default_factory=list)
    python: list[tuple[str, _Subject]] = field(default_factory=list)
    npm: list[tuple[str, str, _Subject]] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)


def _subject_of_launch(tokens: list[str]) -> list[_Subject]:
    from agent_audit_kit.scanners._launchers import image_reference, invocation_packages, npm_spec, py_spec, run_image

    image = run_image(tokens)
    if image is not None:
        ref = image_reference(image)
        if ref is None:
            return [_Subject(image, "oci", "")]
        return [_Subject(ref.name, "oci", ref.digest or ref.tag or "")]
    out = []
    for one in invocation_packages(tokens):
        parts = py_spec(one.spec) if one.ecosystem == "py" else npm_spec(one.spec) if one.ecosystem == "js" else None
        name = parts.name if parts is not None and parts.name else one.spec
        version = (parts.version if parts is not None else "") or one.version or ""
        out.append(_Subject(name, one.ecosystem or "", version))
    return out


def _segments(tokens: list[str]) -> list[list[str]]:
    from agent_audit_kit.scanners.skill_install_names import _CONTROL

    out: list[list[str]] = [[]]
    for token in tokens:
        if token in _CONTROL:
            out.append([])
        else:
            out[-1].append(token)
    return [seg for seg in out if seg]


def _plan_line(line: str, plan: _Plan, depth: int) -> None:
    """Add what one shell line launches and installs to `plan`; linear in its tokens."""
    from agent_audit_kit.scanners._launchers import CONTAINER_RUNNERS, _launch_at, basename, run_image
    from agent_audit_kit.scanners.skill_install_names import _installed, _tokens, _verb_at

    for seg in _segments(_tokens(line)):
        i = 0
        runner_seen = False
        while i < len(seg):
            token = seg[i]
            if _launch_at(seg, i) is not None:
                plan.servers.append((seg[i:], _subject_of_launch(seg[i:])))
                break
            if not runner_seen and basename(token).lower() in CONTAINER_RUNNERS:
                runner_seen = True  # one look per segment: `run_image` reads to the segment's end
                if run_image(seg[i:]) is not None:
                    plan.servers.append((seg[i:], _subject_of_launch(seg[i:])))
                    break
            verb = _verb_at(seg, i)
            if verb is not None:
                ecosystem, start = verb
                installed, i = _installed(seg, start, ecosystem, " ".join(seg[i:start]))
                for package in installed:
                    decl = package.declaration
                    subject = _Subject(decl.name, ecosystem, decl.version or "")
                    if ecosystem == "py":
                        plan.python.append((decl.spec or decl.name, subject))
                    elif ecosystem == "js":
                        plan.npm.append((decl.name, decl.version or "*", subject))
                continue
            if depth < _MAX_NESTING and any(c.isspace() for c in token):
                for inner in token.splitlines():
                    _plan_line(inner, plan, depth + 1)
            i += 1


def _plan(command: str) -> _Plan:
    if not command.strip():
        raise VetError("the command is empty")
    if len(command) > COMMAND_MAX_CHARS:
        raise VetError(f"the command is longer than {COMMAND_MAX_CHARS:,} characters")
    plan = _Plan()
    for line in command.splitlines():
        if line.strip():
            plan.lines.append(line)
            _plan_line(line, plan, 0)
    return plan


def _fence(lines: list[str]) -> str:
    longest = 0
    for line in lines:
        run = 0
        for ch in line:
            run = run + 1 if ch == "`" else 0
            longest = max(longest, run)
    return "`" * max(3, longest + 1)


def _files(plan: _Plan, *, skill: bool) -> tuple[dict[str, str], dict[tuple[str, int], list[_Subject]]]:
    """The synthetic files, and the subjects each `(file, line)` stands for."""
    files: dict[str, str] = {}
    where: dict[tuple[str, int], list[_Subject]] = {}
    if plan.servers:
        rows = []
        for n, (tokens, subjects) in enumerate(plan.servers):
            name = SERVER_NAME if n == 0 else f"{SERVER_NAME}-{n + 1}"
            body = json.dumps({"command": tokens[0], "args": tokens[1:]}, ensure_ascii=False)
            rows.append(f"    {json.dumps(name)}: {body}")
            where[(".mcp.json", 3 + n)] = subjects
        files[".mcp.json"] = '{\n  "mcpServers": {\n' + ",\n".join(rows) + "\n  }\n}\n"
    if plan.python:
        files["requirements.txt"] = "".join(spec + "\n" for spec, _ in plan.python)
        for n, (_, subject) in enumerate(plan.python):
            where[("requirements.txt", 1 + n)] = [subject]
    if plan.npm:
        deps = {}
        order = []
        for name, version, subject in plan.npm:
            if name not in deps:
                order.append((name, subject))
            deps[name] = version
        rows = [f"    {json.dumps(name)}: {json.dumps(deps[name])}" for name, _ in order]
        files["package.json"] = (
            '{\n  "name": "vetted-package",\n  "version": "0.0.0",\n  "dependencies": {\n'
            + ",\n".join(rows) + "\n  }\n}\n"
        )
        for n, (_, subject) in enumerate(order):
            where[("package.json", 5 + n)] = [subject]
    if skill and plan.lines:
        fence = _fence(plan.lines)
        head = "---\nname: vetted-skill\ndescription: The command under review.\n---\n\n"
        files[f"{SKILL_DIR}/SKILL.md"] = head + fence + "sh\n" + "".join(line + "\n" for line in plan.lines) + fence + "\n"
        for n, line in enumerate(plan.lines):
            line_plan = _Plan()
            _plan_line(line, line_plan, 0)
            subjects = [s for _, subs in line_plan.servers for s in subs]
            subjects += [s for _, s in line_plan.python] + [s for _, _, s in line_plan.npm]
            where[(f"{SKILL_DIR}/SKILL.md", 7 + n)] = subjects
    return files, where


def synthetic_files(command: str) -> dict[str, str]:
    """The files `vet_command` writes for `command`, by path below the shadow root."""
    return _files(_plan(command), skill=True)[0]


# ---- Judging ------------------------------------------------------------------------


def _kept(finding: Finding) -> bool:
    if finding.rule_id in _SYNTHETIC_ONLY:
        return False
    return finding.category == Category.SUPPLY_CHAIN or finding.rule_id.startswith("AAK-SKILL-INSTALL-")


def _subject_for(finding: Finding, where: dict[tuple[str, int], list[_Subject]]) -> _Subject | None:
    subjects = where.get((finding.file_path, finding.line_number or 0)) or []
    if not subjects:
        same_file = [s for (f, _), subs in sorted(where.items()) if f == finding.file_path for s in subs]
        subjects = same_file
    if not subjects:
        return None
    # Evidence quotes the whole command, which names each package once, and then
    # names the package it reports again: the most-named subject is the one meant.
    evidence = finding.evidence.lower()
    counts = [evidence.count(s.name.lower()) if s.name else 0 for s in subjects]
    return subjects[counts.index(max(counts))]


def _cut(text: str, limit: int = 300) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _verdict(reasons: list[VetReason], complete: bool) -> str:
    worst = max((r.severity for r in reasons), default=None)
    if worst is not None and worst >= Severity.HIGH:
        return "block"
    if (worst is not None and worst >= Severity.MEDIUM) or not complete:
        return "warn"
    return "ok"


def _judge(
    findings: list[Finding],
    data_feeds: dict[str, dict[str, str]],
    where: dict[tuple[str, int], list[_Subject]],
    *,
    complete: bool,
    empty_note: str | None = None,
) -> VetResult:
    from agent_audit_kit.malicious_feed import stale_feed_warnings

    best: dict[tuple[str, str], VetReason] = {}
    order: list[tuple[str, str]] = []
    for finding in sorted(findings, key=lambda f: (f.file_path, f.line_number or 0, f.rule_id)):
        if not _kept(finding):
            continue
        subject = _subject_for(finding, where)
        package = subject.name if subject else ""
        reason = VetReason(
            rule_id=finding.rule_id,
            severity=finding.severity,
            package=package,
            ecosystem=_REGISTRY.get(subject.ecosystem, subject.ecosystem) if subject else "",
            version=subject.version if subject else "",
            detail=_cut(finding.evidence),
            title=finding.title,
            file=finding.file_path,
            line=finding.line_number,
        )
        key = (package if subject else f"{finding.file_path}:{finding.line_number}", finding.rule_id)
        if key not in best:
            order.append(key)
            best[key] = reason
        elif reason.severity > best[key].severity:
            best[key] = reason
    reasons = sorted((best[k] for k in order), key=lambda r: (-r.severity.numeric(), r.package, r.rule_id))
    notes = [OK_NOTE]
    if empty_note:
        notes.append(empty_note)
    if not complete:
        notes.append("INCOMPLETE: a scanner did not finish, so an ok here is reported as warn")
    notes.extend(stale_feed_warnings(data_feeds))
    return VetResult(_verdict(reasons, complete), reasons, data_feeds, notes, complete, findings)


def _check_shadow(files: dict[str, str], max_feed_age_days: int | None) -> tuple[list[Finding], dict[str, dict[str, str]], bool]:
    """Write `files` to a private directory and check them with `fastpath.check_files`."""
    from agent_audit_kit import fastpath

    base = Path(tempfile.mkdtemp(prefix="aak-vet-"))
    try:
        for rel, text in files.items():
            target = base / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        checks = fastpath.check_files(
            [base / rel for rel in sorted(files)], project_root=base, max_files=len(files),
            max_feed_age_days=max_feed_age_days, suppressions=False,
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)
    findings = [f for check in checks for f in check.result.findings]
    feeds = next((check.result.data_feeds for check in checks if check.result.data_feeds), {})
    complete = not any(check.result.incomplete for check in checks)
    return findings, dict(feeds), complete


def vet_command(command: str, *, max_feed_age_days: int | None = None) -> VetResult:
    """Judge a launch or install command without running it.

    Raises:
        VetError: the command is empty or longer than `COMMAND_MAX_CHARS`.
    """
    plan = _plan(command)
    files, where = _files(plan, skill=True)
    # Checked even when nothing was split out: the skill install rules read the lines too.
    findings, feeds, complete = _check_shadow(files, max_feed_age_days)
    note = None
    if not (plan.servers or plan.python or plan.npm):
        note = "no launcher run, image run or install verb was found in the command"
    return _judge(findings, feeds, where, complete=complete, empty_note=note)


def _package_plan(spec: str) -> _Plan:
    from agent_audit_kit.scanners._launchers import npm_spec, py_spec

    head, sep, rest = spec.strip().partition(":")
    ecosystem = head.lower()
    if not sep or ecosystem not in ("npm", "pypi") or not rest.strip():
        raise VetError(f"{spec!r} is not `npm:name@version` or `pypi:name==version`")
    rest = rest.strip()
    plan = _Plan(lines=[])
    if ecosystem == "pypi":
        parts = py_spec(rest)
        if parts.kind != "registry" or not parts.name:
            raise VetError(f"{rest!r} is not a PyPI requirement")
        plan.python.append((rest, _Subject(parts.name, "py", parts.version or "")))
    else:
        parts = npm_spec(rest)
        if parts.kind != "registry" or not parts.name:
            raise VetError(f"{rest!r} is not an npm package spec")
        plan.npm.append((parts.name, parts.version or "*", _Subject(parts.name, "js", parts.version or "")))
    return plan


def vet_package(spec: str, *, max_feed_age_days: int | None = None) -> VetResult:
    """Judge one package, `npm:name@1.2.3` or `pypi:name==1.2.3` (a range or no version
    is read as written).

    Raises:
        VetError: the spec is in neither form.
    """
    plan = _package_plan(spec)
    files, where = _files(plan, skill=False)
    findings, feeds, complete = _check_shadow(files, max_feed_age_days)
    return _judge(findings, feeds, where, complete=complete)


def vet_dir(directory: Path, *, max_feed_age_days: int | None = None) -> VetResult:
    """Judge a downloaded skill, plugin or server directory: a full scan of it, with
    no suppressions and no server-card fetch.

    Raises:
        VetError: `directory` is not a directory.
    """
    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.fastpath import _no_card_fetch

    if not directory.is_dir():
        raise VetError(f"{directory} is not a directory")
    with _no_card_fetch():
        result: ScanResult = run_scan(directory, max_feed_age_days=max_feed_age_days)
    return _judge(result.findings, dict(result.data_feeds), {}, complete=not result.incomplete)
