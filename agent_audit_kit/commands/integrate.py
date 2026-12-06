"""`aak integrate HOST[,HOST...] [PATH]`: put AgentAuditKit into a project's assistant config.

For each host it writes the MCP entry that runs `aak mcp serve` and the config-gate
hooks, and on request the Agent Skills, a one-line instruction pointer and the
plugin's auditor agent, all pinned to one release (`integrate/hosts.py` names every file). The plan is worked
out first (`integrate/plan.py`), so a refusal anywhere leaves every file as it was;
then each file goes through `fix._replace_inside_project` (refusing a link, a FIFO
or a path outside the project, and moving a new file into place whole), and
`.agent-audit-kit/integrations.json` records what was written so `--uninstall`
removes that and nothing else.

The command writes project files only. A file a user-level row of the surface table
names (`filekinds.classify_absolute`), or any file when the project is the home
directory itself, is written only with `--allow-user-config`, and its diff is printed
before it is written either way.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path
from typing import NoReturn

import click

from agent_audit_kit.commands._common import EXIT_ERROR
from agent_audit_kit.gate.settings import FAIL_ON_LEVELS, ON_FAILURE
from agent_audit_kit.integrate.hosts import ALIASES, HOSTS
from agent_audit_kit.integrate.manifest import MANIFEST_PATH
from agent_audit_kit.integrate.plan import COMPONENTS, Plan, Request, plan

__all__ = ["integrate_cmd", "user_level_files", "write_plan"]

_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+!_-]*")


def _names(value: str, known: tuple[str, ...], what: str, aliases: dict[str, str] | None = None) -> tuple[str, ...]:
    out: list[str] = []
    for raw in value.split(","):
        name = (aliases or {}).get(raw.strip().lower(), raw.strip().lower())
        if name not in known:
            raise click.BadParameter(f"unknown {what} {raw.strip()!r}; one of {', '.join(known)}")
        if name not in out:
            out.append(name)
    return tuple(out)


def user_level_files(root: Path, rels: list[str]) -> list[str]:
    """The files in `rels` that are a user's own configuration rather than a project's."""
    from agent_audit_kit.filekinds import classify_absolute

    homes = {Path.home(), Path.home().resolve()}
    roots = {root, root.resolve()}
    if roots & homes:
        return list(rels)
    return [rel for rel in rels if any(classify_absolute(r / rel, h) is not None for r in roots for h in homes)]


def _diff(p: Plan, rel: str) -> str:
    from agent_audit_kit.fix import _diff_text

    before, after = p.before.get(rel), p.after.get(rel)
    return _diff_text((before or "").encode("utf-8"), (after or "").encode("utf-8"), rel, None)


def _unlink(path: Path, root: Path) -> str | None:
    from agent_audit_kit.fix import _write_refusal

    refused = _write_refusal(path, root)
    if refused is not None:
        return refused
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        return f"{path.name} could not be removed ({exc.strerror or exc})"
    return None


def _make_dirs(root: Path, rel: str) -> str | None:
    from agent_audit_kit.fix import _make_dir_inside_project

    parts = rel.split("/")[:-1]
    for n in range(1, len(parts) + 1):
        refused = _make_dir_inside_project(root.joinpath(*parts[:n]), root)
        if refused is not None:
            return refused
    return None


def _release(root: Path, rel: str) -> None:
    """Remove a directory `aak integrate` created, when it is empty and still a directory."""
    path = root.joinpath(*rel.split("/"))
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            os.rmdir(path)
    except OSError:
        pass


def write_plan(p: Plan) -> list[str]:
    """Write `p`'s files, the manifest last, and return why any was not written.

    A write that fails stops the rest; the manifest is then not written, so it still
    records what was there before, and the files written so far are named.
    """
    from agent_audit_kit.fix import _replace_inside_project

    errors: list[str] = []
    for rel in p.changed():
        path = p.root.joinpath(*rel.split("/"))
        text = p.after[rel]
        if text is None:
            refused = _unlink(path, p.root)
        else:
            refused = _make_dirs(p.root, rel) or _replace_inside_project(path, text.encode("utf-8"), p.root)
        if refused is not None:
            errors.append(f"{rel}: {refused}")
            break
        click.echo(f"{'removed' if text is None else 'wrote'} {rel}")
    if not errors:
        for rel in p.release_dirs:
            _release(p.root, rel)
    return errors


def _refuse(lines: list[str], tail: str = "nothing was written.") -> NoReturn:
    for line in lines:
        click.echo(f"aak integrate: {line}", err=True)
    click.echo(f"aak integrate: {tail}", err=True)
    sys.exit(EXIT_ERROR)


def _show(p: Plan, rels: list[str]) -> None:
    for rel in rels:
        click.echo(_diff(p, rel), nl=False)


@click.command("integrate")
@click.argument("hosts", metavar="HOST[,HOST...]")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option("--with", "components", metavar="COMPONENT[,...]", default=None,
              help="What to write: mcp, hooks, skills, instructions, agent (default: mcp,hooks; "
                   "with --uninstall, everything recorded).")
@click.option("--dry-run", is_flag=True, help="Print each change as a unified diff and write nothing.")
@click.option("--uninstall", is_flag=True, help="Remove what an earlier run wrote, and nothing else.")
@click.option("--on-failure", type=click.Choice(ON_FAILURE), default="block", show_default=True,
              help="What an edit the hook cannot check gets: block denies it, allow lets it through.")
@click.option("--fail-on", type=click.Choice(FAIL_ON_LEVELS), default="high", show_default=True,
              help="The severity at which the hooks deny an edit.")
@click.option("--pin", metavar="VERSION", default=None,
              help="The release every entry runs (default: this one).")
@click.option("--experimental-hooks", is_flag=True,
              help="Also write hooks for a host whose hook input is not yet verified against a real client.")
@click.option("--allow-user-config", is_flag=True,
              help="Write a file that is a user's own configuration, such as ~/.gemini/settings.json when PATH is the "
                   "home directory.")
def integrate_cmd(
    hosts: str, path: str, components: str | None, dry_run: bool, uninstall: bool, on_failure: str,
    fail_on: str, pin: str | None, experimental_hooks: bool, allow_user_config: bool,
) -> None:
    """Write AgentAuditKit's MCP entry, config-gate hooks, skills or pointer into a project.

    HOST is claude, codex, copilot, cursor (or grok-build), gemini, kiro,
    antigravity or opencode. Existing entries are merged with, never replaced; a
    file that does not parse, a link or a FIFO is refused, and any refusal leaves
    every file as it was (exit 2).
    """
    from agent_audit_kit import __version__

    version = __version__ if pin is None else pin
    if not _VERSION_RE.fullmatch(version):
        raise click.BadParameter(f"{version!r} is not a release version", param_hint="--pin")
    request = Request(
        hosts=_names(hosts, tuple(HOSTS), "host", ALIASES),
        components=None if components is None else _names(components, COMPONENTS, "component"),
        version=version, fail_on=fail_on, on_failure=on_failure,
        experimental_hooks=experimental_hooks, uninstall=uninstall,
    )
    _run(plan(Path(path), request), dry_run, allow_user_config, uninstall)


def _run(p: Plan, dry_run: bool, allow_user_config: bool, uninstall: bool) -> None:
    if p.refusals:
        _refuse(p.refusals)
    changed = p.changed()
    user_files = user_level_files(p.root, changed)
    if dry_run or user_files:
        _show(p, changed if dry_run else user_files)
    if user_files and not allow_user_config and not dry_run:
        _refuse([f"{rel} is a user's own configuration, not a project's; the diff above is what would change. "
                 "Add --allow-user-config to write it" for rel in user_files])
    for note in p.notes:
        click.echo(note)
    if dry_run:
        click.echo("dry run: nothing was written" if changed else "nothing to do")
        return
    if not changed:
        click.echo("nothing to do")
        return
    errors = write_plan(p)
    if errors:
        _refuse(errors, f"stopped there; {MANIFEST_PATH} was not updated, so remove what was written by hand.")
    if not uninstall:
        click.echo(f"recorded in {MANIFEST_PATH}; aak integrate --uninstall removes it")
