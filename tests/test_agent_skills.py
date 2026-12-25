"""The Agent Skills in `integrations/plugin/skills/`.

Three skills drive a pinned, offline agent-audit-kit from an assistant: audit a
project, vet something before it is installed, explain and fix a finding. They are
instruction text a model follows, so nothing else would notice when one drifts
from the CLI it drives. These tests hold each skill to:

- the Agent Skills specification, as its reference validator `skills-ref` reads it
  (the `agent-plugin.yml` workflow runs the validator itself);
- this release: every version a skill names is `__version__`, and the release
  sync (`scripts/sync_repo_metadata.py`) moves every one of them;
- the commands and keys that exist: each command in a fenced block parses with
  the real Click tree, each output key a skill names is one the command prints,
  and each `allowed-tools` grant matches a command the skill runs and never one
  that writes, starts a server or reads the network;
- AAK's own rules: a scan of the skills, as shipped and as installed into each
  client's skills directory, reports nothing at any severity.
"""

from __future__ import annotations

import importlib.util
import re
import shlex
import shutil
from pathlib import Path
from typing import Any

import click
import pytest
import yaml

from agent_audit_kit import __version__
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, ScanResult, Severity
from agent_audit_kit.output.compact import compact_report
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
PLUGIN = REPO / "integrations" / "plugin"
SKILLS = PLUGIN / "skills"
NAMES = ("aak-audit-project", "aak-explain-fix", "aak-vet-before-install")
REFERENCE = SKILLS / "aak-audit-project" / "references" / "reading-results.md"
WORKFLOW = REPO / ".github" / "workflows" / "agent-plugin.yml"

# The frontmatter fields the specification defines; skills-ref rejects any other.
SPEC_FIELDS = frozenset({"name", "description", "license", "compatibility", "metadata", "allowed-tools"})
# 1-64 characters of a-z, 0-9 and single inner hyphens.
NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
PINNED = f"uvx agent-audit-kit=={__version__}"
LAUNCHERS = (PINNED, "agent-audit-kit")
VERSION_RE = re.compile(r"\b\d+\.\d+\.\d+\b")
FENCE_RE = re.compile(r"^[ \t]*```bash\n(.*?)^[ \t]*```", re.MULTILINE | re.DOTALL)
BACKTICKED_WORD_RE = re.compile(r"`([a-z][A-Za-z]*)`")
GRANT_RE = re.compile(r"Bash\(([^()]*)\)")


def _split(path: Path) -> tuple[str, str]:
    """(frontmatter, body) of a SKILL.md, split the way skills-ref splits it."""
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} must open with YAML frontmatter"
    parts = text.split("---", 2)
    assert len(parts) == 3, f"{path}: frontmatter is not closed"
    return parts[1], parts[2]


def _frontmatter(name: str) -> dict[str, Any]:
    data = yaml.safe_load(_split(SKILLS / name / "SKILL.md")[0])
    assert isinstance(data, dict)
    return data


def _body(name: str) -> str:
    return _split(SKILLS / name / "SKILL.md")[1]


def _commands(name: str) -> list[str]:
    """Every line of every fenced bash block in a skill's body."""
    lines = []
    for block in FENCE_RE.findall(_body(name)):
        lines.extend(line.strip() for line in block.splitlines() if line.strip())
    return lines


def _grants(name: str) -> list[str]:
    allowed = _frontmatter(name)["allowed-tools"]
    assert isinstance(allowed, str)
    return GRANT_RE.findall(allowed)


def _sync_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "_sync_repo_metadata_for_skills", REPO / "scripts" / "sync_repo_metadata.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- The specification ---------------------------------------------------------------


def test_the_skills_directory_holds_the_three_skills() -> None:
    found = sorted(p.name for p in SKILLS.iterdir() if p.is_dir())
    assert tuple(found) == NAMES
    assert all((SKILLS / n / "SKILL.md").is_file() for n in NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_frontmatter_follows_the_agent_skills_specification(name: str) -> None:
    fm = _frontmatter(name)
    assert set(fm) <= SPEC_FIELDS, sorted(set(fm) - SPEC_FIELDS)
    assert fm["name"] == name, "name must equal the directory name"
    assert len(name) <= 64 and NAME_RE.fullmatch(name)
    for key in ("description", "license", "compatibility", "allowed-tools"):
        assert isinstance(fm[key], str) and fm[key].strip(), key
    assert len(fm["description"]) <= 1024
    assert len(fm["compatibility"]) <= 500
    assert fm["license"] == "Apache-2.0"
    metadata = fm["metadata"]
    assert isinstance(metadata, dict) and metadata
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in metadata.items()), metadata


@pytest.mark.parametrize("name", NAMES)
def test_bodies_stay_short(name: str) -> None:
    assert len(_body(name).splitlines()) < 120


# ---- The release -----------------------------------------------------------------------


def test_every_version_a_skill_names_is_this_release() -> None:
    """A version no sync pattern reads would stay behind at the next cut, so none is allowed."""
    for path in sorted(p for p in SKILLS.rglob("*") if p.is_file()):
        stray = sorted(set(VERSION_RE.findall(path.read_text(encoding="utf-8"))) - {__version__})
        assert stray == [], f"{path.relative_to(REPO)} names {stray}, not {__version__}"
    for name in NAMES:
        fm = _frontmatter(name)
        assert fm["metadata"]["aak-version"] == __version__
        assert f"agent-audit-kit=={__version__}" in fm["compatibility"]


def test_the_release_sync_reads_every_skill_file() -> None:
    module = _sync_module()
    read = set(module._iter_docs())
    missing = [p for p in SKILLS.rglob("*.md") if p not in read]
    assert missing == []


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (f"agent-audit-kit=={__version__} vet", "agent-audit-kit==0.0.1 vet"),
        (f'aak-version: "{__version__}"', 'aak-version: "0.0.1"'),
    ],
)
def test_a_hand_edited_pin_fails_the_sync_check(old: str, new: str) -> None:
    module = _sync_module()
    ref = f"sattyamjjain/agent-audit-kit@v{__version__}"
    text = (SKILLS / "aak-vet-before-install" / "SKILL.md").read_text(encoding="utf-8")
    assert not module._drifts(text, ref, __version__)
    assert old in text
    assert module._drifts(text.replace(old, new, 1), ref, __version__)


@pytest.mark.parametrize("name", NAMES)
def test_a_release_bump_moves_every_pin(name: str, tmp_path: Path) -> None:
    module = _sync_module()
    source = SKILLS / name / "SKILL.md"
    copy = tmp_path / "SKILL.md"
    shutil.copyfile(source, copy)
    expected = source.read_text(encoding="utf-8").count(__version__)
    bumped = "9.9.9"
    ref = f"sattyamjjain/agent-audit-kit@v{bumped}"
    wrote, count = module._rewrite(copy, ref, bumped)
    assert wrote and count == expected
    text = copy.read_text(encoding="utf-8")
    assert __version__ not in text
    assert not module._drifts(text, ref, bumped)
    assert yaml.safe_load(_split(copy)[0])["metadata"]["aak-version"] == bumped


# ---- The commands, grants and keys -----------------------------------------------------


def _parse(command: str) -> click.Context:
    """`command` parsed by the real CLI, as the shell would split it, without running it.

    Not `resilient_parsing`, which swallows an unknown option: a renamed flag must
    fail here.
    """
    launcher = next(p for p in LAUNCHERS if command.startswith(p + " "))
    tokens = shlex.split(command[len(launcher):])
    cmd: click.Command = cli
    name = "agent-audit-kit"
    while isinstance(cmd, click.Group):
        assert tokens and not tokens[0].startswith("-"), command
        sub = cmd.get_command(click.Context(cmd), tokens[0])
        assert sub is not None, f"{command}: no command {tokens[0]!r}"
        name, cmd, tokens = tokens[0], sub, tokens[1:]
    return cmd.make_context(name, tokens)


@pytest.mark.parametrize("name", NAMES)
def test_every_fenced_command_is_a_pinned_aak_command_that_parses(name: str) -> None:
    commands = _commands(name)
    assert commands
    for command in commands:
        assert command.startswith(LAUNCHERS[0] + " ") or command.startswith(LAUNCHERS[1] + " "), command
        ctx = _parse(command)
        assert ctx.command.name in {"scan", "vet", "show", "check-file", "fix"}, command


@pytest.mark.parametrize("name", NAMES)
def test_every_grant_matches_a_command_the_skill_runs(name: str) -> None:
    """Each Bash grant is the `--version` check, a command the body runs, or a `:*`
    prefix of one; the bare launcher forms mirror the pinned ones."""
    commands = _commands(name)
    bare = [c.replace(PINNED + " ", "agent-audit-kit ", 1) for c in commands]
    for grant in _grants(name):
        if grant == "agent-audit-kit --version":
            continue
        if grant.endswith(":*"):
            prefix = grant[:-2]
            assert any(c == prefix or c.startswith(prefix + " ") for c in commands + bare), grant
        else:
            assert grant in commands + bare, grant


def test_no_grant_writes_or_widens_a_scan() -> None:
    """A scan grant is the exact command line, so `--live`, `--llm-scan`,
    `--verify-secrets` or `--output` always asks; a fix grant keeps `--dry-run`."""
    for name in NAMES:
        for grant in _grants(name):
            prefix = grant[:-2] if grant.endswith(":*") else grant
            words = prefix.split()
            if "scan" in words:
                assert prefix == grant and "*" not in grant, grant
            if "fix" in words:
                assert words[words.index("fix") + 1:][:1] == ["--dry-run"], grant
            assert "--live" not in words and "--allow-write" not in words, grant
    applying = [c for c in _commands("aak-explain-fix") if " fix " in c and "--dry-run" not in c]
    assert applying, "the explain-fix skill shows the command that applies a fix"
    applying += [c.replace(PINNED + " ", "agent-audit-kit ", 1) for c in applying]
    for command in applying:
        for grant in _grants("aak-explain-fix"):
            prefix = grant[:-2] if grant.endswith(":*") else grant
            assert not (command == prefix or command.startswith(prefix + " ")), (command, grant)


def _compact_keys() -> set[str]:
    finding = make_finding("AAK-MCP-001", ".mcp.json", "evidence", 1)
    result = ScanResult(findings=[finding])
    result.data_feeds = {
        "maliciousReleases": {"ageDays": "1", "stale": "false"},
        "knownVulnerabilities": {"ageDays": "1", "stale": "false"},
    }
    doc = compact_report(result, min_severity=Severity.INFO, extra={"fileCheck": {}})
    keys = set(doc) | set(doc["counts"]) | set(doc["findings"][0]) | set(doc["byRule"][0]) | set(doc["feeds"])
    for feed in doc["feeds"].values():
        keys |= set(feed)
    return keys


def _vet_words() -> set[str]:
    from agent_audit_kit import vet

    reason = vet.VetReason("AAK-SUPPLY-001", Severity.HIGH, "pkg", "npm", "1.0.0", "detail", "title", "f", 1)
    medium = vet.VetReason("AAK-SUPPLY-001", Severity.MEDIUM, "pkg", "npm", "1.0.0", "detail", "title", "f", 1)
    doc = vet.VetResult("block", [reason], {}, [], True).to_dict()
    verdicts = {vet._verdict([reason], True), vet._verdict([medium], True), vet._verdict([], True)}
    assert verdicts == {"block", "warn", "ok"}
    return set(doc) | set(doc["reasons"][0]) | verdicts


@pytest.mark.parametrize(
    ("path", "vocabulary"),
    [
        (SKILLS / "aak-audit-project" / "SKILL.md", "compact"),
        (REFERENCE, "compact"),
        (SKILLS / "aak-explain-fix" / "SKILL.md", "compact"),
        (SKILLS / "aak-vet-before-install" / "SKILL.md", "vet"),
    ],
)
def test_every_output_key_a_skill_names_exists(path: Path, vocabulary: str) -> None:
    """A one-word name in backticks is an output key (or a verdict, a category, or
    `uvx`): a renamed or misspelt key fails here."""
    known = (_compact_keys() if vocabulary == "compact" else _vet_words()) | {"uvx"}
    known |= {c.value for c in Category}
    named = set(BACKTICKED_WORD_RE.findall(path.read_text(encoding="utf-8")))
    assert named - known == set(), sorted(named - known)


def test_the_reference_documents_every_compact_key() -> None:
    text = REFERENCE.read_text(encoding="utf-8")
    rows = set(re.findall(r"^\| `([A-Za-z]+)` \|", text, re.MULTILINE))
    finding = make_finding("AAK-MCP-001", ".mcp.json", "evidence", 1)
    # AAK-MCP-001 is INFO, below the default floor, so the floor comes down to list it.
    doc = compact_report(ScanResult(findings=[finding]), min_severity=Severity.INFO, extra={"fileCheck": {}})
    assert rows == set(doc) | set(doc["findings"][0])


def test_the_reference_names_every_category() -> None:
    text = REFERENCE.read_text(encoding="utf-8")
    assert [c.value for c in Category if f"`{c.value}`" not in text] == []


def test_no_skill_file_states_a_count() -> None:
    """Counts rot; check_counts.py does not read this tree."""
    count = re.compile(r"\b\d+\s+(?:rules|scanners|categories|commands|platforms|frameworks)\b")
    for path in sorted(SKILLS.rglob("*.md")):
        assert not count.search(path.read_text(encoding="utf-8")), path


# ---- AAK's own scan --------------------------------------------------------------------


def test_skills_pass_aak_scan() -> None:
    """The skills alone; the whole plugin's expected set is tests/test_plugin_dogfood.py's."""
    result = run_scan(SKILLS, strict_loading=True)
    assert not result.incomplete
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == []


def test_no_plugin_finding_is_on_a_skill() -> None:
    result = run_scan(PLUGIN, strict_loading=True)
    assert not result.incomplete
    assert [(f.rule_id, f.file_path) for f in result.findings if f.file_path.startswith("skills/")] == []


@pytest.mark.parametrize("where", [".claude/skills", ".agents/skills", ".cursor/skills"])
def test_skills_pass_aak_scan_where_they_are_installed(where: str, tmp_path: Path) -> None:
    shutil.copytree(SKILLS, tmp_path / where)
    result = run_scan(tmp_path, strict_loading=True)
    assert not result.incomplete
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == []


def test_the_workflow_validates_every_skill_with_a_pinned_skills_ref() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = doc["jobs"]["skills-ref"]["steps"]
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    # The commit pins skills-ref itself (an editable install from it, with --no-deps);
    # requirements/skills-ref.txt pins its dependencies by hash.
    assert re.search(
        r"--no-deps .*-e \"git\+https://github\.com/agentskills/agentskills@[0-9a-f]{40}"
        r"#egg=skills-ref&subdirectory=skills-ref\"", runs.replace("\\\n", " "),
    ), runs
    assert "--require-hashes -r requirements/skills-ref.txt" in runs
    assert "skills-ref validate" in runs and "integrations/plugin/skills/*/" in runs
