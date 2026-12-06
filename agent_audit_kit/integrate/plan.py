"""What `aak integrate` would write or remove, worked out before a byte is written.

`plan` reads each file it touches once, the way every `aak fix` recipe does (refused
when it is a link, a FIFO or outside the project, read without following a link, at
most 1 MB, UTF-8), and edits the text in memory:

1. It takes out what the manifest says the named hosts and components wrote before,
   newest first, each only while it still hashes to what was written; an entry
   another host still holds stays. A re-run therefore replaces its own entries (a new
   `--pin`, other hook options) and, with nothing changed, writes the same bytes.
2. Unless uninstalling, it puts each component in (`writers`), merging into what is
   there and never replacing a user's own entry.
3. It deletes a file `aak integrate` created once nothing of AAK's is left in it,
   names the directories it created that may go, and renders the manifest.

Any refusal leaves the whole plan unwritten: the command names every refused file
and exits 2, so a team never gets the MCP entry without the hooks it asked for.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from agent_audit_kit.integrate import writers
from agent_audit_kit.integrate.hosts import HOSTS, SERVER_NAME, HookOptions, HostSpec, mcp_entry, render_hooks
from agent_audit_kit.integrate.jsontext import JsonEditError, keys_of
from agent_audit_kit.integrate.manifest import MANIFEST_PATH, Entry, Manifest, ManifestError
from agent_audit_kit.integrate.writers import Placed, Refusal

__all__ = ["COMPONENTS", "DEFAULT_COMPONENTS", "MAX_BYTES", "Plan", "Request", "plan"]

COMPONENTS: tuple[str, ...] = ("mcp", "hooks", "skills", "instructions", "agent")
DEFAULT_COMPONENTS: tuple[str, ...] = ("mcp", "hooks")
#: The largest file `aak integrate` reads or edits.
MAX_BYTES = 1_000_000
_EMPTY_JSON = "{}\n"


@dataclass(frozen=True)
class Request:
    """What the command was asked to do.

    Attributes:
        hosts: Host ids (`hosts.HOSTS`), aliases resolved.
        components: The components named with `--with`, or None for the default
            (`mcp` and the hooks a host can take; every component when uninstalling).
        version: The release every entry pins.
        fail_on, on_failure: Passed on to each hook command.
        experimental_hooks: Write hooks for a host in `gate.hosts.UNVERIFIED`.
        uninstall: Remove instead of write.
    """

    hosts: tuple[str, ...]
    components: tuple[str, ...] | None
    version: str
    fail_on: str = "high"
    on_failure: str = "block"
    experimental_hooks: bool = False
    uninstall: bool = False


@dataclass
class Plan:
    """The files before and after, by POSIX path below the root (None: absent)."""

    root: Path
    before: dict[str, str | None] = field(default_factory=dict)
    after: dict[str, str | None] = field(default_factory=dict)
    refusals: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: Directories `aak integrate` created that nothing of AAK's is left in.
    release_dirs: list[str] = field(default_factory=list)

    def changed(self) -> list[str]:
        """The files the plan writes or deletes, the manifest last."""
        out = sorted(rel for rel, text in self.after.items() if text != self.before.get(rel))
        return sorted(out, key=lambda rel: rel == MANIFEST_PATH)

    def get(self, rel: str) -> str | None:
        """The file's text as the plan has it so far, read from disk the first time."""
        if rel not in self.after:
            text = _read(self.root, rel)
            self.before[rel] = text
            self.after[rel] = text
        return self.after[rel]


def _read(root: Path, rel: str) -> str | None:
    from agent_audit_kit.fix import _open_regular, _write_refusal

    path = root / rel
    refused = _write_refusal(path, root)
    if refused is not None:
        raise Refusal(f"{refused}; it is left as it is")
    try:
        with open(_open_regular(path), "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refusal(f"{rel} could not be read ({exc.strerror or exc})") from exc
    if len(raw) > MAX_BYTES:
        raise Refusal(f"{rel} is over 1 MB, which aak integrate does not edit")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal(f"{rel} is not UTF-8, which aak integrate does not edit") from exc


def _guard(out: Plan, step: Callable[[], None]) -> None:
    try:
        step()
    except (Refusal, JsonEditError) as exc:
        out.refusals.append(str(exc))


def plan(root: Path, request: Request) -> Plan:
    """The plan for `request` in the project at `root`; nothing is written."""
    out = Plan(root)
    try:
        text = out.get(MANIFEST_PATH)
        manifest = Manifest() if text is None else Manifest.from_text(text)
    except ManifestError as exc:
        out.refusals.append(f"{MANIFEST_PATH} {exc}; fix or delete it first")
        return out
    except Refusal as exc:
        out.refusals.append(str(exc))
        return out
    pairs = _pairs(request, out)
    if out.refusals:
        return out
    selected = [e for e in manifest.entries if (e.host, e.component) in pairs]
    kept = [e for e in manifest.entries if (e.host, e.component) not in pairs]
    _take_out(out, selected, kept)
    added: list[Entry] = []
    if not request.uninstall:
        for host, component in pairs:
            _guard(out, partial(_put_in, out, request, host, component, kept, added))
        _allowlist_note(out)
    if not out.refusals:
        _finish(out, manifest, kept + added)
    return out


def _pairs(request: Request, out: Plan) -> list[tuple[str, str]]:
    """The (host, component) pairs to write or remove. Hooks for a host with no hook
    file are left out with a note; UNVERIFIED hooks without `--experimental-hooks` are
    refused when `--with` names them and left out with a note when it does not."""
    pairs: list[tuple[str, str]] = []
    named = request.components is not None
    for host in request.hosts:
        spec = HOSTS[host]
        if request.uninstall:
            pairs += [(host, c) for c in (request.components or COMPONENTS)]
            continue
        for component in request.components or DEFAULT_COMPONENTS:
            if component == "hooks" and not _hooks_allowed(spec, request, named, out):
                continue
            if component == "agent" and spec.agent is None:
                out.notes.append(f"{host}: no auditor agent for {spec.name}; the plugin ships one for Claude Code "
                                 "and Copilot only")
                continue
            pairs.append((host, component))
    return pairs


def _hooks_allowed(spec: HostSpec, request: Request, named: bool, out: Plan) -> bool:
    if spec.render_hooks is None:
        out.notes.append(f"{spec.id}: no config-gate hooks for {spec.name}, which has no JSON hook file")
        return False
    if spec.verified:
        return True
    unverified = (f"{spec.id}: the config-gate hooks for {spec.name} are UNVERIFIED: no hook input captured "
                  "from a real client backs them yet (docs/config-gate.md)")
    if request.experimental_hooks:
        out.notes.append(unverified + "; written because of --experimental-hooks")
        return True
    if named:
        out.refusals.append(unverified + "; add --experimental-hooks to write them")
    else:
        out.notes.append(unverified + "; not written (add --experimental-hooks to write them)")
    return False


# ---- 1. Taking out what was written -------------------------------------------------


def _take_out(out: Plan, selected: list[Entry], kept: list[Entry]) -> None:
    shared = {entry.target for entry in kept}
    done: set[tuple[str, str, str, str]] = set()
    for entry in reversed(selected):
        if entry.target in shared or entry.target in done:
            continue
        done.add(entry.target)
        _guard(out, partial(_remove, out, entry))


def _remove(out: Plan, entry: Entry) -> None:
    text = out.get(entry.path)
    if entry.kind == "file":
        if writers.file_remove(text, entry.path, entry.sha256):
            out.after[entry.path] = None
        return
    if text is None:
        return
    keys = keys_of(entry.pointer)
    if entry.kind == "json-key":
        new = writers.json_unset(text, entry.path, keys, entry.sha256, entry.made)
    elif entry.kind == "hook-handler":
        new = writers.json_unappend(text, entry.path, keys, entry.sha256, entry.made)
        if new is None:
            out.notes.append(f"{entry.host}: a hook handler aak integrate wrote in {entry.path} is not there as it "
                             "was written (changed or removed); whatever is there is left as it is")
    elif entry.kind == "md-block":
        new = writers.md_remove(text, entry.path, entry.sha256, entry.lead)
    else:
        new = writers.toml_remove(text, entry.path, keys[0], entry.sha256, entry.lead)
    if new is not None:
        out.after[entry.path] = new


# ---- 2. Putting each component in ---------------------------------------------------


def _put_in(out: Plan, request: Request, host: str, component: str, kept: list[Entry], added: list[Entry]) -> None:
    spec = HOSTS[host]
    place = {"mcp": _mcp, "hooks": _hooks, "skills": _skills, "instructions": _instructions, "agent": _agent}[component]
    pool = kept + added
    already = []
    for rel, item in place(out, spec, request, pool):
        entry = Entry(host, component, rel, item.kind, item.pointer, item.sha256, item.lead, item.made)
        if item.added or any(other.target == entry.target for other in pool):
            added.append(entry)
        else:
            already.append(rel)
    if already and component != "hooks":
        out.notes.append(f"{host}: the {component} entry is already in {', '.join(sorted(set(already)))} as aak "
                         "integrate writes it, but aak integrate did not write it, so --uninstall leaves it")
    if host == "codex" and component == "hooks":
        out.notes.append("codex: Codex runs a project's hooks only once you trust them: run /hooks in Codex")
    if component == "agent" and request.components is not None and "mcp" not in request.components \
            and not any(e.host == host and e.component == "mcp" for e in pool):
        out.notes.append(f"{host}: the auditor agent works through the MCP server's tools; add --with mcp")


def _mcp(out: Plan, spec: HostSpec, request: Request, pool: list[Entry]) -> list[tuple[str, Placed]]:
    target = spec.mcp
    entry = mcp_entry(spec.id, request.version)
    text = out.get(target.path)
    if target.style == "toml":
        new, item = writers.toml_place(text, target.path, target.servers_key, entry)
    else:
        snippet = json.dumps({target.servers_key: {SERVER_NAME: entry}}, indent=2)
        new, item = writers.json_set(_EMPTY_JSON if text is None else text, target.path,
                                     (target.servers_key, SERVER_NAME), entry, snippet)
    out.after[target.path] = new
    return [(target.path, item)]


def _hooks(out: Plan, spec: HostSpec, request: Request, pool: list[Entry]) -> list[tuple[str, Placed]]:
    rel = spec.hooks_path
    assert rel is not None  # _pairs keeps hooks only for a host that has them
    doc = render_hooks(spec.id, HookOptions(request.version, request.fail_on, request.on_failure))
    snippet = json.dumps(doc, indent=2)
    text = out.get(rel)
    text = _EMPTY_JSON if text is None else text
    placed: list[Placed] = []
    for key, value in doc.items():
        if key == spec.merge_key and isinstance(value, dict):
            for event, handlers in value.items():
                text, items = writers.json_append(text, rel, (key, event), handlers, snippet)
                placed += items
        elif isinstance(value, list):
            text, items = writers.json_append(text, rel, (key,), value, snippet)
            placed += items
        else:
            text, item = writers.json_set(text, rel, (key,), value, snippet)
            placed.append(item)
    out.after[rel] = text
    return [(rel, item) for item in placed]


def _skills(out: Plan, spec: HostSpec, request: Request, pool: list[Entry]) -> list[tuple[str, Placed]]:
    from agent_audit_kit.integrate.skills import skill_files

    try:
        files = skill_files(request.version)
    except LookupError as exc:
        raise Refusal(f"{spec.id}: no skills to install: {exc}") from exc
    placed = []
    for name, content in files.items():
        rel = f"{spec.skills_dir}/{name}"
        current = out.get(rel)
        owners = sorted({e.host for e in pool if e.path == rel})
        if current is not None and current != content and owners:
            raise Refusal(f"{rel} was written for {', '.join(owners)} at another release; run aak integrate for "
                          f"{','.join([*owners, spec.id])} with one --pin")
        item = writers.file_place(current, rel, content)
        if item.added:
            out.after[rel] = content
        placed.append((rel, item))
    return placed


def _agent(out: Plan, spec: HostSpec, request: Request, pool: list[Entry]) -> list[tuple[str, Placed]]:
    from agent_audit_kit.integrate.skills import agent_file

    rel = spec.agent
    assert rel is not None  # _pairs keeps the agent only for a host that has one
    try:
        _name, content = agent_file(spec.id)
    except LookupError as exc:
        raise Refusal(f"{spec.id}: no auditor agent to install: {exc}") from exc
    item = writers.file_place(out.get(rel), rel, content)
    if item.added:
        out.after[rel] = content
    return [(rel, item)]


def _instructions(out: Plan, spec: HostSpec, request: Request, pool: list[Entry]) -> list[tuple[str, Placed]]:
    target = spec.instructions
    current = out.get(target.path)
    if target.own_file:
        content = target.front_matter + writers.md_block()
        item = writers.file_place(current, target.path, content)
        if item.added:
            out.after[target.path] = content
    else:
        new, item = writers.md_place(current, target.path)
        out.after[target.path] = new
    return [(target.path, item)]


def _allowlist_note(out: Plan) -> None:
    """Say so when the plan creates Claude Code's project settings beside a `.mcp.json`.

    Such a settings file names no MCP server allowlist, which AAK-TRUST-007 reports.
    `enabledMcpjsonServers` decides which project servers Claude Code starts without
    asking, a trust decision `aak integrate` leaves to the user (decided 2026-12-07),
    so the plan writes none and says how to add one.
    """
    spec = HOSTS["claude"]
    settings, servers = spec.hooks_path, spec.mcp.path
    assert settings is not None
    created = out.before.get(settings, "") is None and out.after.get(settings) is not None
    has_servers = out.after[servers] is not None if servers in out.after else (out.root / servers).is_file()
    if created and has_servers:
        out.notes.append(
            f"claude: the new {settings} names no MCP server allowlist (AAK-TRUST-007). Choosing which "
            f"{servers} servers Claude Code starts without asking is yours: list them in enabledMcpjsonServers, "
            "or run aak fix --unsafe-fixes --rule AAK-TRUST-007 to add an empty list, which approves none"
        )


# ---- 3. Created files, directories and the manifest -----------------------------------


def _empty(rel: str, text: str) -> bool:
    if rel.endswith((".json", ".jsonc")):
        try:
            return json.loads(text) == {}
        except ValueError:
            return False
    return not text.strip()


def _finish(out: Plan, manifest: Manifest, entries: list[Entry]) -> None:
    owned = {entry.path for entry in entries}
    created = set(manifest.created_files) | {
        rel for rel, text in out.after.items() if out.before.get(rel) is None and text is not None
    }
    for rel in sorted(created - owned):
        text = out.after.get(rel)
        if text is not None and _empty(rel, text):
            out.after[rel] = None
    created &= owned
    if entries:
        owned.add(MANIFEST_PATH)
    dirs = set(manifest.created_dirs)
    for rel in owned:
        if out.before.get(rel) is None and (rel == MANIFEST_PATH or out.after.get(rel, "") is not None):
            dirs |= _new_dirs(out.root, rel)
    out.release_dirs = sorted((d for d in dirs if not any(o.startswith(d + "/") for o in owned)),
                              key=lambda d: (-d.count("/"), d))
    if entries:
        out.after[MANIFEST_PATH] = Manifest(entries, sorted(created), sorted(dirs - set(out.release_dirs))).to_text()
    else:
        out.after[MANIFEST_PATH] = None


def _new_dirs(root: Path, rel: str) -> set[str]:
    """The directories above `rel` that do not exist yet."""
    parts = rel.split("/")[:-1]
    return {"/".join(parts[:n]) for n in range(1, len(parts) + 1)
            if not os.path.lexists(root.joinpath(*parts[:n]))}
