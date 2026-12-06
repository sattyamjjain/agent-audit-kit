"""OWASP Agentic Skills Top 10 (AST10) — the statically decidable subset.

AST10 v1 (OWASP incubator project, `www-project-agentic-skills-top-10`) names ten
risks in agent *skills*: the behaviour layer between the model and the tools.
Most of them are not a static question. This module ships the four where a check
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
    capability its own body exercises.

Writing those again would report one defect twice, which is the failure the
composition pass was built to avoid.

What this module adds
---------------------
`AAK-AST02-001` (AST02 Supply Chain Compromise, and the pinning half of AST07)
    A skill bundle that pulls an external resource with nothing pinning it: a
    branch instead of a commit, `releases/latest`, a bare domain, an unpinned
    package. AST02's own evidence is that this is the common case rather than an
    edge one -- Air Security's *Circus of Skills* found 17,822 of 142,836 live
    skills (~12.4%, 6.7M installs) resting on at least one untrusted external
    resource, and *SkillJacking* showed 925 of them sitting on sources that could
    be taken over outright. The check is deterministic because it reads what the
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

import json
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    find_line_number,
    in_skip_dir,
    linear_find,
    loads_json,
    make_finding,
    read_text_capped,
)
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
from agent_audit_kit.scanners.skill_composition import _parse_frontmatter

_RULE_PROVENANCE = "AAK-AST02-001"
_RULE_METADATA = "AAK-AST04-001"
_RULE_REMOTE_INSTRUCTIONS = "AAK-AST05-001"
_RULE_CROSS_PLATFORM = "AAK-AST10-001"

RULE_IDS = frozenset({
    _RULE_PROVENANCE, _RULE_METADATA, _RULE_REMOTE_INSTRUCTIONS, _RULE_CROSS_PLATFORM,
})

# AST10 category ids this module decides statically. The README states the other
# seven as not covered; `tests/test_agentic_skills.py` holds that list against
# the ten the OWASP repo actually publishes, so a category cannot quietly move
# from "not covered" to unmentioned.
COVERED_AST_CATEGORIES = ("AST02", "AST04", "AST05", "AST07", "AST10")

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
            rel = directory.relative_to(project_root).as_posix() or "."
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
            found = _unpinned_install(text)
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

    for bundle in _bundles(project_root):
        remote, remote_files = _remote_instruction_findings(bundle, project_root, judged)
        found = (
            _provenance_findings(bundle)
            + _metadata_findings(bundle)
            + remote
            + _cross_platform_findings(bundle)
        )
        if found:
            findings.extend(found)
            scanned.update(f"{bundle.rel}/{name}" for name in bundle.manifests)
            scanned.update(remote_files)

    return findings, scanned
