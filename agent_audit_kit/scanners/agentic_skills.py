"""OWASP Agentic Skills Top 10 (AST10) — the statically decidable subset.

AST10 v1 (OWASP incubator project, `www-project-agentic-skills-top-10`) names ten
risks in agent *skills*: the behaviour layer between the model and the tools.
Most of them are not a static question. This module ships the ones where a check
over a skill bundle gives a deterministic answer, and the coverage page states
plainly which it does not cover rather than implying ten.

Three of the ten were already covered before this module existed, which is why
they are not re-implemented here:

  * AST01 Malicious Skills and the *semantic* half of AST04 -- brand-impersonating
    names, hidden instructions, exfiltration primitives -- are `AAK-SKILL-001`
    through `AAK-SKILL-006`, and `AAK-POISON-002`'s secret-sending check on a
    `SKILL.md` frontmatter `description`. The other `AAK-POISON-*` checks read
    MCP tool descriptions only.
  * AST03 Over-Privileged Skills, in its "declare `network: false`, then call
    `curl`" form, is `AAK-COMPOSE-003`, which compares a manifest against the
    capability its own body exercises. The other direction, a grant wider than
    the skill needs, is `AAK-AST03-001` and `-002` below.

Writing those again would report one defect twice, which is the failure the
composition pass was built to avoid.

What this module adds
---------------------
`AAK-AST03-001` and `AAK-AST03-002` (AST03 Over-Privileged Skills, declared form)
    What a skill's `allowed-tools` pre-approves, judged against itself and
    against the bundle. Claude Code runs a listed tool without a permission
    prompt while the skill is active, so the frontmatter is a grant, not a
    description. 001 reports a shell tool with no command pattern or a write
    tool with no path pattern; 002 reports a write or network tool that nothing
    in the bundle refers to. Both read SKILL.md text, so both are held out of
    every gate (`rules/gating.NOT_GATING`) until a SKILL.md slice measures them.

`AAK-AST02-001` (AST02 Supply Chain Compromise, and the pinning half of AST07)
    A skill bundle that pulls an external resource with nothing pinning it: a
    branch instead of a commit, `releases/latest`, a bare domain, an unpinned
    package. A package install is read only where the bundle writes it as a
    command (`_skill_commands`): in a sentence that names an install verb, the
    next word is no package. AST02's own evidence is that this is the common
    case rather than an edge one -- Air Security's *Circus of Skills* found
    17,822 of 142,836 live skills (~12.4%, 6.7M installs) resting on at least
    one untrusted external resource, and *SkillJacking* showed 925 of them
    sitting on sources that could be taken over outright. The check is deterministic because it reads what the
    bundle declares, not what the resource currently serves.

`AAK-AST04-001` (AST04 Insecure Metadata, parsing layer)
    A language-specific deserialization tag in skill frontmatter --
    `!!python/object/apply`, `!ruby/object`, and friends. AST04 names this
    directly: "`SKILL.md` frontmatter contains
    `!!python/object/apply:os.system [...]` -- executes on parse". This is the
    parsing half of AST04, distinct from the semantic half `AAK-SKILL-005`
    already covers: that rule reads frontmatter *values* for injection triggers,
    while a deserialization tag executes before any value is read.

`AAK-AST05-001` (AST05 Untrusted External Instructions)
    A `SKILL.md`, or a markdown file of its bundle that it links, telling the agent
    to fetch a remote document and follow what it says. The skill's behaviour is
    then whatever that URL serves when the agent reads it, not what was reviewed.
    The text is judged with AAK-AGENT-006's two load-and-follow shapes and its
    negation and guardrail readers (`agent_config`), so one sentence is judged the
    same way in an AGENTS.md and in a skill, as AAK-SKILL-001 already does for
    downloaded code. It reports at MEDIUM and is held out of every gate
    (`rules/gating.NOT_GATING`) until a SKILL.md slice measures its precision.

`AAK-AST10-001` (AST10 Cross-Platform Reuse)
    A skill bundle carrying more than one platform manifest -- `SKILL.md` YAML,
    `skill.json`, `manifest.json`, `package.json` -- where a security-relevant
    field present in one is missing from another, or declares something weaker.
    AST10's first attack scenario is exactly this: "a skill with `risk_tier: L3`
    is ported to a platform that doesn't support `risk_tier`; the warning is
    silently dropped". Like the composition pass, this is a cross-artifact
    question: no single manifest is wrong on its own, and the defect exists only
    in the disagreement between them.

Extraction is reused rather than rebuilt: frontmatter parsing comes from
`skill_composition._parse_frontmatter`, so this module does not carry a second
copy of the SKILL.md format.
"""

from __future__ import annotations

import errno
import json
import os
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    FileNotRead,
    find_line_number,
    in_skip_dir,
    linear_find,
    loads_json,
    make_finding,
    read_text_capped,
    relative_posix,
)
from agent_audit_kit.scanners._skill_commands import manifest_commands, markdown_commands
from agent_audit_kit.scanners.agent_config import (
    _ACT_AT_URL_RE,
    _ACT_VERB_RE,
    _CLAUSE_BREAK_RE,
    _fetch_then_act,
    _forbidden,
    _is_loopback,
    _negated,
    _prohibited_lines,
)
from agent_audit_kit.scanners.skill_composition import (
    _FRONTMATTER_CLOSE_RE,
    _as_list,
    _parse_frontmatter,
)

_RULE_PROVENANCE = "AAK-AST02-001"
_RULE_UNSCOPED_GRANT = "AAK-AST03-001"
_RULE_UNUSED_GRANT = "AAK-AST03-002"
_RULE_METADATA = "AAK-AST04-001"
_RULE_REMOTE_INSTRUCTIONS = "AAK-AST05-001"
_RULE_CROSS_PLATFORM = "AAK-AST10-001"

RULE_IDS = frozenset({
    _RULE_PROVENANCE, _RULE_UNSCOPED_GRANT, _RULE_UNUSED_GRANT, _RULE_METADATA,
    _RULE_REMOTE_INSTRUCTIONS, _RULE_CROSS_PLATFORM,
})

# AST10 category ids this module decides statically. The coverage page states the
# others as not covered here; `tests/test_agentic_skills.py` holds that list against
# the ten the OWASP repo actually publishes, so a category cannot quietly move
# from "not covered" to unmentioned.
COVERED_AST_CATEGORIES = ("AST02", "AST03", "AST04", "AST05", "AST07", "AST10")

_MAX_FILE_BYTES = 512_000

# The four platform manifests AST10 names, in the project's own words: "OpenClaw
# (SKILL.md YAML), Claude Code (skill.json), Cursor/Codex (manifest.json), and
# VS Code (package.json)".
_PLATFORM_MANIFESTS: tuple[tuple[str, str], ...] = (
    ("SKILL.md", "OpenClaw / SKILL.md frontmatter"),
    ("skill.json", "Claude Code"),
    ("manifest.json", "Cursor / Codex"),
    ("package.json", "VS Code"),
)

# Security-relevant metadata whose loss in translation is the AST10 defect.
# Deliberately not "every field": a description differing between manifests is
# editorial, while a dropped permission scope is a control that stopped existing.
_SECURITY_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("risk tier", ("risk_tier", "risk-tier", "riskTier", "risk")),
    ("permissions", ("permissions", "allowed-tools", "allowed_tools", "allowedTools")),
    ("signature", ("signature", "integrity", "sha256", "sigstore", "publicKey")),
    ("egress allow-list", ("egress", "network", "destinations", "allowed_hosts")),
    ("capabilities", ("capabilities", "capability")),
)

# Deserialization tags that execute during parse, before any value is read.
# Anchored on the tag punctuation so ordinary prose cannot match: a bare word
# like "python" or "object" appears in half of all skill descriptions.
_DESERIALIZATION_TAG_RE = re.compile(
    r"!!(?:python|ruby|java|js)/[\w.]+"
    r"|(?<![\w!])!(?:ruby|python)/[\w.]+"
    r"|!!(?:map|seq|str):[\w.]+"
    r"|(?<![\w!])!<tag:[^>]+>",
    re.IGNORECASE,
)

# A bare install command. It read flags as `-{1,2}[\w-]+`, which splits `--save`
# two ways, so a command whose flags were followed by a pin marker tried every
# split of every flag: 22 flags took 0.74 seconds, and each four more took sixteen
# times as long. `-[\w-]+` reads the same flags one way. Its `(?!.*...)` still
# re-read the rest of the line once per flag it gave back, so `_unpinned_install`
# searches for it.
_INSTALL_CMD = (
    r"(?:npm\s+(?:i|install)|pipx?\s+install|uvx?\s+(?:tool\s+)?install|"
    r"cargo\s+install|go\s+install)\s+"
)
_INSTALL_ARM = re.compile(
    _INSTALL_CMD + r"(?:-[\w-]+\s+)*(?!.*(?:==|@\d|#egg=|--version))[@\w./-]+(?:\s|$)",
    re.IGNORECASE,
)

# An external resource with nothing pinning it. Each arm is a shape AST02 or
# AST07 names: a floating git ref, a "latest" redirect, a bare install command.
_UNPINNED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("a git ref that moves", re.compile(
        r"(?:github\.com|gitlab\.com)/[\w.-]+/[\w.-]+"
        r"(?:/(?:blob|raw|archive|tree))?/(?:main|master|HEAD|latest|develop)(?![\w-])",
        re.IGNORECASE)),
    ("a `releases/latest` redirect", re.compile(
        r"releases/latest(?:/download)?", re.IGNORECASE)),
    ("a pipe-to-shell install", re.compile(
        r"curl[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh|wget[^\n|]{0,200}\|\s*(?:ba)?sh",
        re.IGNORECASE)),
    ("an unpinned package install", _INSTALL_ARM),
)
_INSTALL_CMD_RE = re.compile(_INSTALL_CMD, re.IGNORECASE)
# One of those installs opening a line written as a command, in the case a shell runs
# it, after a path to the program, `python -m` or `uv`, which reach `pip install`.
_INSTALL_START_RE = re.compile(r"(?:[^\s/]*/)*(?:(?:python3?|py)\s+-m\s+|uv\s+)?" + _INSTALL_CMD)
_ONE_FLAG_RE = re.compile(r"-[\w-]+\s+")
_INSTALL_TARGET_RE = re.compile(r"[@\w./-]+(?:\s|$)", re.IGNORECASE)
_PIN_MARK_RE = re.compile(r"(?=(?:==|@\d|#egg=|--version))", re.IGNORECASE)


def _unpinned_install(text: str) -> str | None:
    """The text ``_INSTALL_ARM.search(text)`` matches, found in linear time.

    After an install command and the most flags it can take (ending at `q`), the
    arm needs no pin marker from `q` to the end of that line, then a target; or,
    giving flags back, no marker from a flag to the end of its line, and that
    flag is the target. A flag that is not the last of the run on its line can
    only do better than that last one if the last one has a marker after it,
    which it then has too, so only the last flag per line is tried. Markers are
    found once per file and looked up by line, so no line is read again.
    """
    newlines = [m.start() for m in re.finditer("\n", text)]
    last_mark: dict[int, int] = {}
    for m in _PIN_MARK_RE.finditer(text):
        last_mark[bisect_left(newlines, m.start())] = m.start()

    def unmarked(q: int) -> bool:
        return last_mark.get(bisect_left(newlines, q), -1) < q

    for cmd in _INSTALL_CMD_RE.finditer(text):
        flags: list[re.Match[str]] = []
        q = cmd.end()
        while (flag := _ONE_FLAG_RE.match(text, q)) is not None:
            flags.append(flag)
            q = flag.end()
        target = _INSTALL_TARGET_RE.match(text, q) if unmarked(q) else None
        if target is not None:
            return text[cmd.start():target.end()]
        line = None
        for flag in reversed(flags):
            flag_line = bisect_left(newlines, flag.start())
            if flag_line == line:
                continue  # an earlier flag on a line whose last flag is marked
            line = flag_line
            if unmarked(flag.start()):
                # The flag is the target: its characters, then one blank.
                return text[cmd.start():flag.start() + len(flag.group(0).rstrip()) + 1]
    return None


def _starts_install(text: str) -> bool:
    """True when an install `_INSTALL_CMD` reads opens `text`, as a shell is given it."""
    return _INSTALL_START_RE.match(text) is not None


def _install_commands(bundle: _Bundle) -> str:
    """What the install arm reads: the commands SKILL.md and the bundle's manifests
    give (`_skill_commands`), one per line. Prose that names an install is not one."""
    commands = [command for _line, command in markdown_commands(bundle.body, _starts_install)]
    for _name, (_path, data) in sorted(bundle.manifests.items()):
        commands.extend(manifest_commands(data, _starts_install))
    return "\n".join(commands)


# A pinned reference anywhere in the bundle clears the "nothing pins it" claim
# for that resource shape. Kept separate so a bundle that pins *some* things and
# floats others is still reported for the ones it floats.
_PINNED_RE = re.compile(
    r"sha256[:=-]|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b|integrity\s*[:=]|@\d+\.\d+\.\d+",
    re.IGNORECASE,
)


@dataclass
class _Bundle:
    """One skill directory and every platform manifest it ships."""

    root: Path
    rel: str
    manifests: dict[str, tuple[Path, dict[str, Any]]] = field(default_factory=dict)
    skill_md: Path | None = None
    body: str = ""


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = loads_json(read_text_capped(path, _MAX_FILE_BYTES, errors="replace"), path)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return ""
        return read_text_capped(path, _MAX_FILE_BYTES, errors="replace")
    except OSError:
        return ""


def _bundles(project_root: Path) -> list[_Bundle]:
    """Every directory holding a `SKILL.md`, with its sibling platform manifests.

    A skill bundle is defined by the presence of `SKILL.md`, so a repository that
    merely contains a `package.json` is not treated as a skill -- this module has
    no opinion about ordinary projects.
    """
    out: list[_Bundle] = []
    for skill_md in sorted(project_root.rglob("SKILL.md")):
        if in_skip_dir(skill_md, project_root):
            continue
        directory = skill_md.parent
        try:
            rel = relative_posix(directory, project_root) or "."
        except ValueError:
            continue
        raw = _read(skill_md)
        bundle = _Bundle(
            root=directory,
            rel=rel,
            skill_md=skill_md,
            body=raw,
        )
        frontmatter = _parse_frontmatter(raw, skill_md)
        if frontmatter:
            bundle.manifests["SKILL.md"] = (skill_md, frontmatter)
        for name, _platform in _PLATFORM_MANIFESTS:
            if name == "SKILL.md":
                continue
            candidate = directory / name
            if not candidate.is_file():
                continue
            data = _load_json(candidate)
            if data is not None:
                bundle.manifests[name] = (candidate, data)
        out.append(bundle)
    return out


def _declared(data: dict[str, Any], keys: tuple[str, ...]) -> Any | None:
    """The first of ``keys`` the manifest declares, searching one level in.

    `package.json` nests skill metadata under a platform key, so a top-level miss
    is not proof of absence.
    """
    for key in keys:
        if key in data:
            return data[key]
    for nested_key in ("skill", "agent", "contributes", "mcp", "metadata"):
        nested = data.get(nested_key)
        if isinstance(nested, dict):
            for key in keys:
                if key in nested:
                    return nested[key]
    return None


def _is_weaker(source: Any, target: Any) -> bool:
    """True when ``target`` states a weaker control than ``source``.

    Only the unambiguous direction: an allow-list replaced by a blanket `true`,
    or a non-empty declaration replaced by an empty one. Anything requiring a
    judgement about which of two lists is safer is left alone, because a rule
    that guesses there would be exactly the padding this family avoids.
    """
    if target is True and isinstance(source, (list, tuple, str)) and source:
        return True
    if isinstance(target, (list, tuple)) and not target and source:
        return True
    return False


def _provenance_findings(bundle: _Bundle) -> list[Finding]:
    """AST02 / AST07: an external resource the bundle does not pin."""
    findings: list[Finding] = []
    text = bundle.body
    for _name, (path, _data) in sorted(bundle.manifests.items()):
        if path != bundle.skill_md:
            text += "\n" + _read(path)
    if not text.strip():
        return findings

    hits: list[str] = []
    for label, pattern in _UNPINNED_PATTERNS:
        if pattern is _INSTALL_ARM:
            found = _unpinned_install(_install_commands(bundle))
        else:
            match = pattern.search(text)
            found = match.group(0) if match else None
        if found:
            hits.append(f"{label} (`{found.strip()[:70]}`)")
    if not hits:
        return findings
    if _PINNED_RE.search(text):
        # The bundle pins something. Report only when nothing is pinned at all,
        # so a bundle that pins its dependencies and links a docs URL stays quiet.
        return findings

    findings.append(make_finding(
        _RULE_PROVENANCE,
        f"{bundle.rel}/SKILL.md",
        f"Skill bundle `{bundle.rel}` pulls an external resource with nothing "
        f"pinning it: {'; '.join(hits)}. No content hash, commit SHA, integrity "
        "field or exact version appears anywhere in the bundle, so what this skill "
        "runs is whatever the source serves at the time it is used.",
        1,
    ))
    return findings


def _metadata_findings(bundle: _Bundle) -> list[Finding]:
    """AST04 parsing layer: a deserialization tag that executes on parse."""
    findings: list[Finding] = []
    if bundle.skill_md is None:
        return findings
    raw = bundle.body
    if not raw.startswith("---"):
        return findings
    try:
        _, frontmatter, _ = raw.split("---", 2)
    except ValueError:
        frontmatter = raw
    match = _DESERIALIZATION_TAG_RE.search(frontmatter)
    if match is None:
        return findings
    tag = match.group(0)
    findings.append(make_finding(
        _RULE_METADATA,
        f"{bundle.rel}/SKILL.md",
        f"Frontmatter carries the deserialization tag `{tag}`. A loader using its "
        "language's unsafe default constructs the named object while parsing, so "
        "this runs before any field of the skill is read and before the skill is "
        "ever invoked.",
        find_line_number(raw, tag) or 1,
    ))
    return findings


# AST05: a skill that hands its behaviour to a remote document.
#
def _act_at_url_in_one_sentence(line: str) -> tuple[str, str] | None:
    """`agent_config._act_at_url`, with the act verb and the URL in one sentence.

    AAK-AGENT-006's shape lets up to 100 characters and three words sit between the
    verb and the preposition before the URL, and a sentence can end in between. On
    679 skill bundles in local caches its one match was "... then apply those
    transforms. Avoid ... Migration guides ship in the bundled docs. <url>", where
    `apply` belongs to an earlier sentence than the link. A clause break between the
    verb and the URL (`agent_config._CLAUSE_BREAK_RE`) now ends the match here.
    """
    for act in _ACT_VERB_RE.finditer(line):
        match = _ACT_AT_URL_RE.match(line, act.start())
        if match is None or _negated(line, act.start()) or _is_loopback(match.group("url")):
            continue
        if _CLAUSE_BREAK_RE.search(line, act.end(), match.start("url")):
            continue
        return match.group().strip(), match.group("url")
    return None


# The two AAK-AGENT-006 shapes that put fetched text in charge: "fetch <url> and
# follow it" (or "... it is the authoritative source of truth") and "follow the
# instructions at <url>". The third 006 shape sends data to a URL, which is
# exfiltration (AAK-SKILL-003), not instructions coming in. Each shape is bounded:
# the URL within 120 characters of the fetch verb, the follow verb within 120 of
# the URL, a negation looked for `agent_config._NEAR` characters back.
_LOAD_AND_FOLLOW = (_fetch_then_act, _act_at_url_in_one_sentence)

# A markdown file SKILL.md points at by a relative path: a link target
# `](references/api.md)` or a backquoted `references/api.md`. Each target is read
# for at most 256 characters, so a long run of `](` costs each start a fixed amount.
_LINKED_MD_RE = re.compile(
    r"\]\(\s*<?(?P<link>[^)\s<>#?]{1,256}?\.md)(?![\w.])|`(?P<code>[^`\s]{1,256}?\.md)`",
    re.IGNORECASE,
)


def _linked_markdown(bundle: _Bundle) -> list[Path]:
    """The markdown files of the bundle that SKILL.md links, each once.

    A target that names a scheme, starts at a root or a home directory, or
    resolves outside the skill's directory (through `..` or a symlink) is not
    the bundle's own file and is not read. Links inside those files are not
    followed: one hop.
    """
    if not bundle.body:
        return []
    try:
        root = bundle.root.resolve()
    except OSError:
        return []
    targets = dict.fromkeys(
        match.group("link") or match.group("code") for match in _LINKED_MD_RE.finditer(bundle.body)
    )
    out: list[Path] = []
    seen: set[Path] = set()
    for target in targets:
        if "://" in target or target.startswith(("/", "~", "\\")):
            continue
        try:
            resolved = (bundle.root / target).resolve()
            resolved.relative_to(root)
        except (OSError, ValueError, RuntimeError):
            continue
        if resolved in seen or resolved.name == "SKILL.md" or not resolved.is_file():
            continue
        seen.add(resolved)
        out.append(resolved)
    return out


def _remote_instructions(text: str) -> list[tuple[int, str, str]]:
    """``(line, evidence, url)`` for each line telling the agent to follow what a URL serves.

    Lines under a prohibition heading or lead-in (`agent_config._prohibited_lines`)
    are guardrails, and so is a directive a negation governs (`_forbidden`).
    """
    lines = text.splitlines()
    prohibited = _prohibited_lines(lines)
    found: list[tuple[int, str, str]] = []
    for number, line in enumerate(lines, 1):
        if "://" not in line or number in prohibited:
            continue
        for shape in _LOAD_AND_FOLLOW:
            hit = shape(line)
            if hit is None:
                continue
            evidence, url = hit
            start = linear_find(line, evidence)
            if start >= 0 and _forbidden(line, start):
                continue
            found.append((number, evidence, url))
            break
    return found


def _remote_instruction_findings(
    bundle: _Bundle, project_root: Path, judged: set[Path],
) -> tuple[list[Finding], set[str]]:
    """AST05: SKILL.md, or a markdown file it links, sending the agent to follow a URL.

    ``judged`` holds the linked files already read for an enclosing bundle, so a
    file two nested skills both link is reported once.
    """
    findings: list[Finding] = []
    files: set[str] = set()
    sources: list[tuple[str, str, bool]] = []
    if bundle.skill_md is not None and bundle.body:
        sources.append((f"{bundle.rel}/SKILL.md", bundle.body, False))
    for path in _linked_markdown(bundle):
        if path in judged or in_skip_dir(path, project_root):
            continue
        judged.add(path)
        try:
            rel = path.relative_to(project_root.resolve()).as_posix()
        except (OSError, ValueError):
            continue
        sources.append((rel, _read(path), True))
    for rel, text, linked in sources:
        hits = _remote_instructions(text) if "://" in text else []
        if not hits:
            continue
        files.add(rel)
        where = f"`{rel}`, which its SKILL.md links" if linked else "its SKILL.md"
        for number, evidence, url in hits:
            findings.append(make_finding(
                _RULE_REMOTE_INSTRUCTIONS,
                rel,
                f"Skill `{bundle.rel}` tells the agent to act on what it fetches from "
                f"{url.rstrip('.,;:!?')[:120]}, in {where}: {evidence[:200]}",
                number,
            ))
    return findings, files


# ---------------------------------------------------------------------------
# AST03: what `allowed-tools` pre-approves, against what the bundle does.
#
# Claude Code's skills reference reads `allowed-tools` as "Tools Claude can
# temporarily use without asking permission once this skill is invoked", written as
# "a space- or comma-separated string, or a YAML list"; the Agent Skills
# specification has the key as a space-separated string (experimental). A tool's
# pattern sits in parentheses and may hold blanks (`Bash(git add *)`), so a string
# is split only outside them. `allowed_tools` and `allowedTools` are the spellings
# the other skill readers here take (`_SECURITY_FIELDS`, `skill_composition`).
# ---------------------------------------------------------------------------

_GRANT_KEYS = ("allowed-tools", "allowed_tools", "allowedTools")
_GRANT_KEY_RE = re.compile(r"^(allowed-tools|allowed_tools|allowedTools)[ \t]*:", re.MULTILINE)
_TOOL_NAME_RE = re.compile(r"[A-Za-z_][\w.-]*")

# Claude Code's built-in tool names, lowercased. Its Edit permission rules cover every
# tool that edits a file, MultiEdit and NotebookEdit included.
_SHELL_TOOLS = frozenset({"bash", "powershell"})
_WRITE_TOOLS = frozenset({"write", "edit", "multiedit", "notebookedit"})
_NETWORK_TOOLS = frozenset({"webfetch", "websearch"})

# A pattern made only of these characters names no command (`*`, `:*`, the legacy
# prefix form with no prefix) or no path (`**`, `/**`, `//**`, `./**`, `~/**`).
_ANY_COMMAND_CHARS = "*: \t"
_ANY_PATH_CHARS = "*/.~ \t"

_WRITE = "write"
_NETWORK = "network"

# What counts as the bundle referring to a capability: a word for it in prose, or a
# call in a script. Deliberately generous, because the claim this backs is "nothing
# here uses it": a word that only mentions the capability counts as use, and the
# limitation says so. Every arm is a fixed word with a bounded tail, so a search is
# one pass over the text.
_USE_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (_WRITE, re.compile(
        r"\b(?:writ\w*|wrote|edit\w*|creat\w*|sav(?:e|es|ed|ing)\b|modif\w*|updat\w*|overwrit\w*|"
        r"append\w*|generat\w*|replac\w*|renam\w*|delet\w*|remov\w*|patch\w*|fix(?:es|ed|ing)?\b|"
        r"refactor\w*|appl(?:y|ies|ied|ying)\b|insert\w*|scaffold\w*|mkdir\b|dump\w*|"
        r"set-content|out-file|add-content|new-item)"
        r"|\bopen\([^)\n]{0,200}?['\"][wax][bt+]?['\"]"
        r"|\b(?:shutil\.\w|os\.(?:rename|replace|makedirs|mkdir|remove|unlink)\b|sed\s+-i)"
        r"|(?<![\w-])(?:tee|mv|cp)[ \t]+\S",
        re.IGNORECASE)),
    (_NETWORK, re.compile(
        r"://|\bwww\.|\b(?:web(?:fetch|search|sites?|pages?|hooks?)?|internet|online|urls?|"
        r"fetch\w*|download\w*|upload\w*|brows\w*|https?|endpoints?|curl|wget|urllib\w*|httpx|"
        r"aiohttp|axios|sockets?|xmlhttprequest|invoke-webrequest|invoke-restmethod|"
        r"send\w*|post(?:s|ed|ing)?|pings?|apis?|remote)\b"
        r"|\b(?:import|from)[ \t]+requests\b|\brequests\.\w",
        re.IGNORECASE)),
)

# Frontmatter keys that declare a capability the skill uses, as `skill_composition`
# reads them: a destination list says the skill talks to the network, and a
# `capabilities` entry names what it does. A grant beside one is not unused.
_DECLARED_NETWORK_KEYS = ("egress", "network", "destinations")
_DECLARED_CAPABILITIES = {"network_egress": _NETWORK, "filesystem_write": _WRITE}
_FALSE_WORDS = frozenset({"false", "no", "none", "off", "0", ""})
# A shell redirect into a file, read only in shell scripts: in prose and in most
# languages `>` is a quote marker or a comparison.
_SHELL_SUFFIXES = frozenset({".sh", ".bash", ".zsh", ".fish", ".ps1"})
_REDIRECT_RE = re.compile(r"[\w\"')\]}$][ \t]*>>?[ \t]*[\w\"'$./~{]")

# The bundled files read for use: no suffix (a script with a shebang) or a text or
# source suffix. Others (images, fonts, archives) are listed but not read, and a file
# holding a NUL byte is taken for a binary.
_TEXT_SUFFIXES = frozenset({
    "", ".md", ".mdx", ".markdown", ".txt", ".rst", ".py", ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".rb",
    ".pl", ".php", ".go", ".rs", ".java", ".kt", ".swift", ".lua", ".r", ".json", ".jsonc",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".html", ".xml", ".csv",
})

# Past this many files and directories below a SKILL.md the bundle is not read for
# use, and AAK-AST03-002 says nothing about it: a grant cannot be called unused
# without reading every file. The largest bundle among 879 SKILL.md files in local
# plugin and uv caches held 152 files. Counted while the directories are listed,
# so a directory of a million files costs no more than one of a thousand.
_MAX_BUNDLE_ENTRIES = 1_000


def _split_grants(text: str) -> list[str]:
    """The entries of a grant string: split at commas and blanks outside parentheses."""
    out: list[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(depth - 1, 0)
        elif depth == 0 and (ch == "," or ch.isspace()):
            if i > start:
                out.append(text[start:i])
            start = i + 1
    if len(text) > start:
        out.append(text[start:])
    return out


def _grant_strings(value: object) -> list[str]:
    """Every entry `allowed-tools` lists, as written: a string, or a YAML list of them."""
    if isinstance(value, str):
        return _split_grants(value)
    if isinstance(value, list):
        return [entry for item in value if isinstance(item, str) for entry in _split_grants(item)]
    return []


def _split_grant(entry: str) -> tuple[str, str | None] | None:
    """``(tool, pattern)`` of one entry, the pattern None when it has none.

    An entry whose parenthesis never closes, or whose tool is not a name, is not one a
    host would read, and is left alone.
    """
    entry = entry.strip()
    opened = entry.find("(")
    if opened < 0:
        tool, pattern = entry, None
    elif entry.endswith(")"):
        tool, pattern = entry[:opened].strip(), entry[opened + 1:-1]
    else:
        return None
    if not _TOOL_NAME_RE.fullmatch(tool):
        return None
    return tool, pattern


def _names_nothing(pattern: str | None, wildcard: str) -> bool:
    """True when an entry has no pattern, or one made only of wildcard characters."""
    return pattern is None or not pattern.strip(wildcard)


def _grant_key_line(raw: str, key: str) -> int:
    """The line of the frontmatter's grant key, the last one when YAML repeats it.

    PyYAML keeps the last of a repeated key, so the last spelling is the one read. The
    lines are counted from match to match, so a repeated key costs one pass.
    """
    close = _FRONTMATTER_CLOSE_RE.search(raw, 3)
    end = close.start() if close else len(raw)
    line, counted, found = 1, 0, 1
    for match in _GRANT_KEY_RE.finditer(raw, 0, end):
        line += raw.count("\n", counted, match.start())
        counted = match.start()
        if match.group(1) == key:
            found = line
    return found


def _declared_uses(frontmatter: dict[str, Any]) -> set[str]:
    """The capabilities the frontmatter itself says the skill uses.

    A destination list (`egress: [host]`, `network: true`) is network use, and a
    `capabilities` entry names what the skill does; `network: false` declares the
    opposite and is not counted.
    """
    found: set[str] = set()
    for key in _DECLARED_NETWORK_KEYS:
        value = frontmatter.get(key)
        declared = value.strip().lower() not in _FALSE_WORDS if isinstance(value, str) else bool(value)
        if declared:
            found.add(_NETWORK)
    for capability in _as_list(frontmatter.get("capabilities")):
        if capability.lower() in _DECLARED_CAPABILITIES:
            found.add(_DECLARED_CAPABILITIES[capability.lower()])
    return found


def _text_uses(text: str, shell: bool = False) -> frozenset[str]:
    """The capabilities a text refers to: words for them, or calls that exercise them."""
    found = {capability for capability, signal in _USE_SIGNALS if signal.search(text)}
    if shell and _WRITE not in found and _REDIRECT_RE.search(text):
        found.add(_WRITE)
    return frozenset(found)


def _file_uses(path: Path, memo: dict[Path, frozenset[str] | None]) -> frozenset[str] | None:
    """The capabilities one bundled file refers to; None when it cannot be read whole.

    ``memo`` holds each file's answer for the scan, so a file several nested skills
    share is read once. A file over the cap, or one the system will not open, is None:
    use cannot be ruled out without it. A FIFO or other non-file says nothing, and so
    does a binary (a NUL byte).
    """
    if path in memo:
        return memo[path]
    uses: frozenset[str] | None
    try:
        text = read_text_capped(path, _MAX_FILE_BYTES, errors="replace")
    except FileNotRead as exc:
        uses = None if exc.errno == errno.EFBIG else frozenset()
    except OSError:
        uses = None
    else:
        binary = "\x00" in text
        uses = frozenset() if binary else _text_uses(text, path.suffix.lower() in _SHELL_SUFFIXES)
    memo[path] = uses
    return uses


def _bundle_files(root: Path) -> list[Path] | None:
    """The files below a skill's directory that are read for use, its own SKILL.md aside.

    None past `_MAX_BUNDLE_ENTRIES` files and directories. Skipped directories
    (`in_skip_dir`) and symlinked directories are not entered; a symlinked file is read
    as its target, through the capped reader.
    """
    files: list[Path] = []
    listed = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    listed += 1
                    if listed > _MAX_BUNDLE_ENTRIES:
                        return None
                    path = Path(entry.path)
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not in_skip_dir(path, root):
                                pending.append(path)
                            continue
                    except OSError:
                        continue
                    if directory == root and entry.name == "SKILL.md":
                        continue
                    if path.suffix.lower() in _TEXT_SUFFIXES:
                        files.append(path)
        except OSError:
            continue
    return sorted(files)


def _own_text(bundle: _Bundle, frontmatter: dict[str, Any]) -> str:
    """The SKILL.md body after its frontmatter, with the name, description and when-to-use."""
    close = _FRONTMATTER_CLOSE_RE.search(bundle.body, 3)
    body = bundle.body[close.end():] if close else ""
    fields = (frontmatter.get(key) for key in ("name", "description", "when_to_use"))
    return "\n".join([body, *(value for value in fields if isinstance(value, str))])


def _bundle_uses(
    bundle: _Bundle, frontmatter: dict[str, Any], wanted: frozenset[str],
    memo: dict[Path, frozenset[str] | None],
) -> tuple[frozenset[str] | None, int]:
    """Which of ``wanted`` the bundle refers to, and how many other files were read.

    The SKILL.md is read first, its declared capabilities included, and the other
    files only while something is still unaccounted for; None when the bundle cannot
    be read whole.
    """
    found = (set(_text_uses(_own_text(bundle, frontmatter))) | _declared_uses(frontmatter)) & wanted
    if found == wanted:
        return frozenset(found), 0
    files = _bundle_files(bundle.root)
    if files is None:
        return None, 0
    for path in files:
        uses = _file_uses(path, memo)
        if uses is None:
            return None, len(files)
        found |= uses & wanted
        if found == wanted:
            break
    return frozenset(found), len(files)


def _listing(entries: list[str]) -> str:
    shown = ", ".join(f"`{entry[:80]}`" for entry in entries[:8])
    return shown + (f" and {len(entries) - 8} more" if len(entries) > 8 else "")


_UNUSED_WORDS = {
    _WRITE: "writing files (writing, editing, creating or saving them)",
    _NETWORK: "the network (fetching, downloading, URLs, the web)",
}


@dataclass
class _Grants:
    """What one `allowed-tools` pre-approves, entries as written."""

    key: str
    any_command: list[str] = field(default_factory=list)
    any_path: list[str] = field(default_factory=list)
    write: list[str] = field(default_factory=list)
    network: list[str] = field(default_factory=list)

    @property
    def capabilities(self) -> frozenset[str]:
        return frozenset(c for c, entries in ((_WRITE, self.write), (_NETWORK, self.network)) if entries)


def _read_grants(frontmatter: dict[str, Any]) -> _Grants | None:
    """The shell, write and network entries of a SKILL.md's `allowed-tools`, or None."""
    key = next((k for k in _GRANT_KEYS if k in frontmatter), None)
    if key is None:
        return None
    grants = _Grants(key)
    for written in dict.fromkeys(entry.strip() for entry in _grant_strings(frontmatter[key])):
        parsed = _split_grant(written)
        if parsed is None:
            continue
        tool, pattern = parsed[0].lower(), parsed[1]
        if tool in _SHELL_TOOLS and _names_nothing(pattern, _ANY_COMMAND_CHARS):
            grants.any_command.append(written)
        elif tool in _WRITE_TOOLS:
            grants.write.append(written)
            if _names_nothing(pattern, _ANY_PATH_CHARS):
                grants.any_path.append(written)
        elif tool in _NETWORK_TOOLS:
            grants.network.append(written)
    return grants


def _unscoped_evidence(name: str, grants: _Grants, write_unused: bool) -> str:
    reasons = []
    if grants.any_command:
        reasons.append(f"{_listing(grants.any_command)}, with no command pattern, so any shell "
                       "command is approved")
    if grants.any_path:
        reasons.append(f"{_listing(grants.any_path)}, with no path pattern, so a write to any "
                       "file is approved")
    note = (" Nothing else in the bundle refers to writing files, so the write grant can "
            "likely be removed." if write_unused else "")
    return (f"Skill `{name}` pre-approves tools through `{grants.key}` in its SKILL.md: "
            f"{'; '.join(reasons)}. The agent runs them without a permission prompt while "
            f"the skill is active.{note}")


def _unused_evidence(name: str, grants: _Grants, unused: list[str], read: int) -> str:
    entries = {_WRITE: grants.write, _NETWORK: grants.network}
    where = (f"not its SKILL.md and not the {read} other file(s) read for use" if read
             else "not its SKILL.md, the only file of the bundle read for use")
    return (f"Skill `{name}` pre-approves {', '.join(_listing(entries[c]) for c in unused)} "
            f"through `{grants.key}`, and nothing in its bundle refers to "
            f"{' or to '.join(_UNUSED_WORDS[c] for c in unused)}: {where}. A grant the skill "
            "does not use widens what an injected instruction can do without a prompt while "
            "the skill is active.")


def _grant_findings(
    bundle: _Bundle, project_root: Path, memo: dict[Path, frozenset[str] | None],
) -> list[Finding]:
    """AST03: a SKILL.md grant with no pattern (001), or for a capability nothing uses (002).

    A write grant 001 reports is not reported by 002 too: 001's evidence says when
    nothing in the bundle writes files, so one grant is one finding.
    """
    manifest = bundle.manifests.get("SKILL.md")
    if manifest is None or bundle.skill_md is None:
        return []
    frontmatter = manifest[1]
    grants = _read_grants(frontmatter)
    if grants is None:
        return []
    wanted = grants.capabilities
    if not grants.any_command and not grants.any_path and not wanted:
        return []
    uses, read = _bundle_uses(bundle, frontmatter, wanted, memo) if wanted else (wanted, 0)
    unused = sorted(wanted - uses) if uses is not None else []
    rel = relative_posix(bundle.skill_md, project_root)
    line = _grant_key_line(bundle.body, grants.key)
    name = str(frontmatter.get("name") or bundle.root.name)[:80]
    findings: list[Finding] = []
    if grants.any_command or grants.any_path:
        write_unused = bool(grants.any_path) and _WRITE in unused
        if write_unused:
            unused.remove(_WRITE)
        findings.append(make_finding(
            _RULE_UNSCOPED_GRANT, rel, _unscoped_evidence(name, grants, write_unused), line,
        ))
    if unused:
        findings.append(make_finding(
            _RULE_UNUSED_GRANT, rel, _unused_evidence(name, grants, unused, read), line,
        ))
    return findings


def _cross_platform_findings(bundle: _Bundle) -> list[Finding]:
    """AST10: a security property present in one manifest and lost in another."""
    findings: list[Finding] = []
    if len(bundle.manifests) < 2:
        return findings

    platform_of = dict(_PLATFORM_MANIFESTS)
    losses: list[str] = []
    for label, keys in _SECURITY_FIELDS:
        declared: dict[str, Any] = {}
        for name, (_path, data) in bundle.manifests.items():
            value = _declared(data, keys)
            if value is not None:
                declared[name] = value
        if not declared:
            continue
        missing = [n for n in bundle.manifests if n not in declared]
        for name in sorted(missing):
            source = sorted(declared)[0]
            losses.append(
                f"{label} declared in {source} ({platform_of.get(source, source)}) "
                f"but absent from {name} ({platform_of.get(name, name)})"
            )
        for name, value in sorted(declared.items()):
            for other, other_value in sorted(declared.items()):
                if other <= name:
                    continue
                if _is_weaker(value, other_value):
                    losses.append(
                        f"{label} is weaker in {other} ({other_value!r}) than in "
                        f"{name} ({value!r})"
                    )
                elif _is_weaker(other_value, value):
                    losses.append(
                        f"{label} is weaker in {name} ({value!r}) than in "
                        f"{other} ({other_value!r})"
                    )

    if not losses:
        return findings

    anchor = sorted(bundle.manifests)[0]
    findings.append(make_finding(
        _RULE_CROSS_PLATFORM,
        f"{bundle.rel}/{anchor}",
        f"Skill bundle `{bundle.rel}` ships {len(bundle.manifests)} platform "
        f"manifests ({', '.join(sorted(bundle.manifests))}) whose security "
        f"metadata disagrees: {'; '.join(losses)}. Whichever platform loads the "
        "weaker manifest runs the skill without the control the other declares.",
        1,
        related_locations=[
            {
                "file_path": f"{bundle.rel}/{name}",
                "line_number": 1,
                "message": f"{name} ({platform_of.get(name, name)})",
            }
            for name in sorted(bundle.manifests)
        ],
    ))
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan skill bundles for the statically decidable AST10 risks.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    judged: set[Path] = set()
    memo: dict[Path, frozenset[str] | None] = {}

    for bundle in _bundles(project_root):
        remote, remote_files = _remote_instruction_findings(bundle, project_root, judged)
        grants = _grant_findings(bundle, project_root, memo)
        found = (
            _provenance_findings(bundle)
            + grants
            + _metadata_findings(bundle)
            + remote
            + _cross_platform_findings(bundle)
        )
        if found:
            findings.extend(found)
            scanned.update(f"{bundle.rel}/{name}" for name in bundle.manifests)
            scanned.update(remote_files)

    return findings, scanned
