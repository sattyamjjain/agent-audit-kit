"""Nested `.agent-audit-kit.yml` files: settings for the files below a subdirectory.

In a monorepo each package can carry its own `.agent-audit-kit.yml`. The root
config (the scanned directory's, or `--config`) still sets everything about the
scan; a nested one sets only what applies to the files below its directory, the
keys `commands/_config_keys` marks `any` or `nested`:

- `ignore-paths`, relative to its directory, and `exclude-rules`;
- `severity-overrides`;
- `custom-rules`, which must resolve inside its directory and judge only the
  files there (`load_custom`);
- `waivers` (a waiver's `path` is relative to its directory, and one without a
  `path` covers the directory) and `inline-suppressions`;
- `include-advisory`;
- `owner` and `business-unit`, which the JSON and SARIF reports name on each
  finding below it.

A finding is governed by every config from the root down to the nearest one above
its file. Lists append: each nested `exclude-rules`, `ignore-paths` and `waivers`
adds to what the configs above it set. Single values and maps override: the
nearest `include-advisory`, `inline-suppressions`, `owner` and `business-unit`
win, and so does the nearest entry for each key of `severity-overrides`. Any other
key in a nested config is a setting of the whole scan and is ignored with a
warning (`_config_keys.nested_config_warnings`).

None of it gets below an org policy's floor: `commands/_policy_scan.attach_tree`
holds each nested list to the floor as it holds the root's (a locked rule stays
on, an ignored path outside `allowed-ignore-paths` is scanned), the floor's waiver
bounds and locked rules apply to nested waivers, and a nested override lowers a
severity only where a root one may.

Discovery (`discover`) is one `os.walk` of the project, pruned as the scanners
prune theirs (`_helpers.kept_dirs`) and below the paths the scan ignores, and
reads at most `MAX_CONFIGS` nested configs. A tree holding more is reported as
INCOMPLETE against the first one left unread. A one-file check (`aak check-file`,
`aak scan --stdin`, the language server, the hooks) reads only the configs on
its files' own paths (`for_paths`), the ones the walk would find for them. Every
lookup by path walks that path's directories, so its cost grows with the path's
depth, not with the number of configs or of entries in them.

A nested config the capped reader refuses (over `CONFIG_MAX_BYTES`, not a regular
file, YAML nested or aliased past its bounds) is not used: the scan files
AAK-INTERNAL-SCANNER-FAIL against it and is INCOMPLETE. A readable one with a
malformed value raises `ValueError` naming it, as the root config does (`aak
scan` exits 2).
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from agent_audit_kit.commands._config_keys import nested_config_warnings
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    SKIP_DIR_PAIRS,
    SKIP_DIRS,
    FileNotRead,
    RefusedYAML,
    kept_dirs,
    load_yaml,
    read_text_capped,
)
from agent_audit_kit.suppression.waivers import Waiver, normalize_path, parse_waivers

if TYPE_CHECKING:
    from agent_audit_kit.custom_rules.loader import Loaded

__all__ = [
    "CONFIG_NAME",
    "MAX_CONFIGS",
    "OWNER_MAX_CHARS",
    "SCANNER_NAME",
    "ConfigTree",
    "Scope",
    "discover",
    "for_paths",
    "load_custom",
]

CONFIG_NAME = ".agent-audit-kit.yml"
#: The most nested configs one scan reads.
MAX_CONFIGS = 1_000
#: The longest `owner` or `business-unit` value.
OWNER_MAX_CHARS = 200
#: How a nested config the scan could not use is named in AAK-INTERNAL-SCANNER-FAIL.
SCANNER_NAME = "Nested configs"


@dataclass(frozen=True)
class Scope:
    """One nested config, its paths made relative to the scanned root.

    Attributes:
        directory: Its directory below the root, POSIX (`packages/a`).
        source: The file, as reports name it (`packages/a/.agent-audit-kit.yml`).
        ignore_paths: Its `ignore-paths`, each below `directory`.
        exclude_rules: Its `exclude-rules`.
        severity_overrides: Its `severity-overrides`, checked.
        waivers: Its `waivers`, each held to `directory`.
        inline_suppressions, include_advisory: Its values, None when unset.
        owner, business_unit: Its `owner` and `business-unit`, None when unset.
        custom_rules: Its `custom-rules` entries, relative to `directory`.
        warnings: Lines about keys it sets that apply to nothing.
    """

    directory: str
    source: str
    ignore_paths: tuple[str, ...] = ()
    exclude_rules: tuple[str, ...] = ()
    severity_overrides: Mapping[str, str] = field(default_factory=dict)
    waivers: tuple[Waiver, ...] = ()
    inline_suppressions: bool | None = None
    include_advisory: bool | None = None
    owner: str | None = None
    business_unit: str | None = None
    custom_rules: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def settings(self) -> list[str]:
        """What it sets, one `key: value` line each, for `aak scan --list-configs`."""
        out: list[str] = []
        for key, value in (("owner", self.owner), ("business-unit", self.business_unit)):
            if value is not None:
                out.append(f"{key}: {value}")
        for key, items in (("ignore-paths", self.ignore_paths), ("exclude-rules", self.exclude_rules),
                           ("custom-rules", self.custom_rules)):
            if items:
                out.append(f"{key}: {', '.join(items)}")
        if self.severity_overrides:
            pairs = ", ".join(f"{k}={v}" for k, v in sorted(self.severity_overrides.items()))
            out.append(f"severity-overrides: {pairs}")
        if self.waivers:
            out.append(f"waivers: {len(self.waivers)}")
        for key, flag in (("inline-suppressions", self.inline_suppressions),
                          ("include-advisory", self.include_advisory)):
            if flag is not None:
                out.append(f"{key}: {'true' if flag else 'false'}")
        return out


class ConfigTree:
    """The nested configs of one scanned root, and the settings each path runs with."""

    def __init__(
        self,
        root: Path,
        scopes: Iterable[Scope] = (),
        *,
        root_source: str | None = None,
        refused: Mapping[str, str] | None = None,
        unread: int = 0,
    ) -> None:
        self.root = root
        self.scopes: tuple[Scope, ...] = tuple(sorted(scopes, key=lambda s: s.directory))
        self.root_source = root_source
        #: A nested config not used, by its path below the root, with why.
        self.refused: dict[str, str] = dict(refused or {})
        #: Nested configs past `MAX_CONFIGS`, not read.
        self.unread = unread
        self._by_dir = {s.directory: s for s in self.scopes}
        self._ignored = frozenset(p for s in self.scopes for p in s.ignore_paths)
        self._excluding: dict[str, set[str]] = {}
        for scope in self.scopes:
            for rule_id in scope.exclude_rules:
                self._excluding.setdefault(rule_id, set()).add(scope.directory)
        self._merged: dict[str, dict[str, str]] = {}
        self._chains: dict[str, tuple[Scope, ...]] = {}
        self._dirs_ignored: dict[str, bool] = {}

    def with_scopes(self, scopes: Iterable[Scope]) -> ConfigTree:
        """The same tree with `scopes` in place of its own (held to a floor)."""
        return ConfigTree(self.root, scopes, root_source=self.root_source, refused=self.refused,
                          unread=self.unread)

    @property
    def warnings(self) -> list[str]:
        return [line for s in self.scopes for line in s.warnings]

    @property
    def filters(self) -> bool:
        """Whether any nested config drops findings (`exclude-rules`, `ignore-paths`)."""
        return bool(self._ignored or self._excluding)

    @property
    def waivers(self) -> tuple[Waiver, ...]:
        return tuple(w for s in self.scopes for w in s.waivers)

    def inline_scopes(self) -> tuple[tuple[str, bool], ...]:
        """`(directory, inline-suppressions)` for each nested config that sets it."""
        return tuple((s.directory, s.inline_suppressions) for s in self.scopes if s.inline_suppressions is not None)

    def sets(self, attribute: str) -> bool:
        """Whether any nested config sets `attribute` (a `Scope` field)."""
        return any(getattr(s, attribute) not in (None, (), {}) for s in self.scopes)

    def _chain(self, file_path: str) -> tuple[Scope, ...]:
        """The nested configs above `file_path`, nearest first. Kept per directory and
        each built from its parent's, so the findings of a tree cost one step per
        directory and one lookup per finding, however many configs there are."""
        directory = normalize_path(file_path).rpartition("/")[0]
        if not directory:
            return ()
        memo = self._chains
        found = memo.get(directory)
        if found is not None:
            return found
        pending: list[str] = []
        current = directory
        while current and current not in memo:
            pending.append(current)
            current = current.rpartition("/")[0]
        chain = memo[current] if current else ()
        for each in reversed(pending):
            scope = self._by_dir.get(each)
            if scope is not None:
                chain = (scope, *chain)
            memo[each] = chain
        return chain

    def _nearest(self, file_path: str, attribute: str) -> Any:
        for scope in self._chain(file_path):
            value = getattr(scope, attribute)
            if value is not None:
                return value
        return None

    def nearest(self, file_path: str) -> Scope | None:
        """The nested config nearest above `file_path`, None when the root's governs it."""
        chain = self._chain(file_path)
        return chain[0] if chain else None

    def _dir_ignored(self, directory: str) -> bool:
        memo = self._dirs_ignored
        pending: list[str] = []
        current = directory
        while current and current not in memo:
            pending.append(current)
            current = current.rpartition("/")[0]
        state = memo[current] if current else False
        for each in reversed(pending):
            state = state or each in self._ignored
            memo[each] = state
        return state

    def ignored(self, file_path: str) -> bool:
        """Whether a nested `ignore-paths` covers `file_path` (the path or a directory above it)."""
        if not self._ignored:
            return False
        path = normalize_path(file_path).rstrip("/")
        return path in self._ignored or self._dir_ignored(path.rpartition("/")[0])

    def excluded(self, file_path: str, rule_id: str) -> bool:
        """Whether a nested config above `file_path` lists `rule_id` in `exclude-rules`."""
        dirs = self._excluding.get(rule_id)
        if not dirs:
            return False
        return any(scope.directory in dirs for scope in self._chain(file_path))

    def include_advisory(self, file_path: str, default: bool) -> bool:
        value = self._nearest(file_path, "include_advisory")
        return default if value is None else bool(value)

    def overrides(self, file_path: str, base: Mapping[str, str]) -> Mapping[str, str]:
        """`base` (the root's `severity-overrides`) with each nested config's above
        `file_path` laid over it, nearest last; built once per config."""
        chain = [scope for scope in self._chain(file_path) if scope.severity_overrides]
        if not chain:
            return base
        nearest = chain[0].directory
        merged = self._merged.get(nearest)
        if merged is None:
            merged = dict(base)
            for scope in reversed(chain):
                merged.update(scope.severity_overrides)
            self._merged[nearest] = merged
        return merged

    def override_key(self, file_path: str) -> str:
        """The nearest nested config above `file_path` that sets `severity-overrides` ("" for none)."""
        for scope in self._chain(file_path):
            if scope.severity_overrides:
                return scope.directory
        return ""

    def attribute(self, findings: Iterable[Finding]) -> None:
        """Name on each finding the config that governs it, and its owner and business
        unit (the nearest that set them). Nothing is named in a tree without a nested config."""
        if not self.scopes:
            return
        for finding in findings:
            path = finding.file_path or ""
            nearest = None if os.path.isabs(path) else self.nearest(path)
            finding.config = nearest.source if nearest is not None else self.root_source
            if nearest is not None:
                finding.owner = self._nearest(path, "owner")
                finding.business_unit = self._nearest(path, "business_unit")

    def describe(self) -> list[str]:
        """`aak scan --list-configs`: each config, the directory it governs and what it sets."""
        lines = [f"Root: {self.root_source or '(no .agent-audit-kit.yml; built-in defaults)'}"]
        if not self.scopes and not self.refused and not self.unread:
            lines.append("No nested .agent-audit-kit.yml below the root.")
        for scope in self.scopes:
            lines.append(f"{scope.source} (governs {scope.directory}/)")
            lines.extend(f"  {line}" for line in scope.settings() or ["(sets nothing a nested config may set)"])
        for shown, reason in sorted(self.refused.items()):
            lines.append(f"{shown}: not read ({reason})")
        return lines


# ---- Reading one nested config ----------------------------------------------------------


def _items(value: object, source: str, key: str) -> list[str]:
    """A list key, as the root config takes it: a YAML list or a comma-separated string."""
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list) and all(isinstance(v, (str, int, float)) for v in value):
        return [str(v).strip() for v in value if str(v).strip()]
    raise ValueError(f"{key} in {source} must be a list or a comma-separated string (got {value!r})")


def _inside(entry: str, directory: str) -> str | None:
    """`entry` (relative to `directory`) as a path below the root, or None when it
    leaves the directory (absolute, or a `..` part). `.` is the directory itself."""
    text = entry.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    text = text.rstrip("/")
    if text in ("", "."):
        return directory
    if text.startswith("/") or (len(text) > 1 and text[1] == ":") or ".." in text.split("/"):
        return None
    return f"{directory}/{text}"


def _flag(value: object, source: str, key: str) -> bool | None:
    if value is None or isinstance(value, bool):
        return value
    raise ValueError(f"{key} in {source} must be true or false (got {value!r})")


def _text(value: object, source: str, key: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > OWNER_MAX_CHARS:
        raise ValueError(f"{key} in {source} must be text of 1 to {OWNER_MAX_CHARS} characters (got {value!r})")
    return value.strip()


def _scoped_waiver(waiver: Waiver, directory: str) -> Waiver:
    """A nested waiver with its `path` below the root; without one it covers the directory."""
    if not waiver.path:
        return replace(waiver, path=directory + "/")
    shown = _inside(waiver.path, directory)
    if shown is None:
        raise ValueError(f"{waiver.label}: path {waiver.path} leaves {directory}/; a nested waiver covers its own files")
    folder = waiver.path.endswith("/") or shown == directory
    return replace(waiver, path=shown + ("/" if folder else ""))


def _scope(config: dict[str, Any], directory: str, source: str) -> Scope:
    """One nested config's keys, checked and made relative to the root.

    Raises:
        ValueError: a malformed value, naming the file.
    """
    from agent_audit_kit.custom_rules.loader import configured_entries
    from agent_audit_kit.policy.overrides import check_overrides

    warnings = nested_config_warnings(config, source)
    ignore: list[str] = []
    for entry in _items(config.get("ignore-paths"), source, "ignore-paths"):
        shown = _inside(entry, directory)
        if shown is None:
            warnings.append(f"{source}: ignore-paths entry {entry} leaves {directory}/, so it is ignored")
        else:
            ignore.append(shown)
    try:
        custom = configured_entries(config)
    except ValueError:
        raise ValueError(f"custom-rules in {source} must be a path or a list of paths and globs") from None
    return Scope(
        directory=directory,
        source=source,
        ignore_paths=tuple(dict.fromkeys(ignore)),
        exclude_rules=tuple(dict.fromkeys(_items(config.get("exclude-rules"), source, "exclude-rules"))),
        severity_overrides=check_overrides(config.get("severity-overrides"), f"severity-overrides in {source}"),
        waivers=tuple(_scoped_waiver(w, directory) for w in parse_waivers(config.get("waivers"), source)),
        inline_suppressions=_flag(config.get("inline-suppressions"), source, "inline-suppressions"),
        include_advisory=_flag(config.get("include-advisory"), source, "include-advisory"),
        owner=_text(config.get("owner"), source, "owner"),
        business_unit=_text(config.get("business-unit"), source, "business-unit"),
        custom_rules=tuple(custom),
        warnings=tuple(warnings),
    )


def _read(root: Path, directory: str) -> tuple[Scope | None, str]:
    """The `Scope` of the nested config in `directory`, or None and why the capped
    reader refused it.

    Raises:
        ValueError: YAML that does not parse, or a malformed value.
    """
    source = f"{directory}/{CONFIG_NAME}"
    path = root / directory / CONFIG_NAME
    try:
        data = load_yaml(read_text_capped(path, CONFIG_MAX_BYTES), path)
    except RefusedYAML as exc:
        return None, str(exc)
    except FileNotRead as exc:
        return None, exc.strerror or str(exc)
    except OSError as exc:
        return None, f"it could not be read ({type(exc).__name__})"
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ValueError(f"{source} is not valid YAML: {exc}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return Scope(directory, source, warnings=(f"{source} is not a mapping of keys, so it sets nothing",)), ""
    return _scope(data, directory, source), ""


def _build(
    root: Path, directories: Sequence[str], *, root_source: str | None, unread: int = 0, first_unread: str = "",
) -> ConfigTree:
    scopes: list[Scope] = []
    refused: dict[str, str] = {}
    for directory in directories:
        scope, reason = _read(root, directory)
        if scope is None:
            refused[f"{directory}/{CONFIG_NAME}"] = reason
        else:
            scopes.append(scope)
    if unread:
        refused[f"{first_unread}/{CONFIG_NAME}"] = (
            f"the scan reads at most {MAX_CONFIGS:,} nested configs; this one and {unread - 1:,} more were not read"
        )
    return ConfigTree(root, scopes, root_source=root_source, refused=refused, unread=unread)


def _clean(prefixes: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for prefix in prefixes:
        text = normalize_path(str(prefix)).strip().rstrip("/")
        if text and text != ".":
            out.append(text)
    return tuple(out)


def _under(rel: str, prefixes: tuple[str, ...]) -> bool:
    return any(rel == p or rel.startswith(p + "/") for p in prefixes)


def discover(root: Path, *, ignore: Iterable[str] = (), root_source: str | None = None) -> ConfigTree:
    """Every nested config below `root`: one walk, pruned as the scanners prune
    theirs and below each path in `ignore`, reading at most `MAX_CONFIGS`.

    Raises:
        ValueError: a nested config that does not parse or holds a malformed value.
    """
    skipped = _clean(ignore)
    found: list[str] = []
    unread = 0
    first_unread = ""
    root_str = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root_str):
        rel = os.path.relpath(dirpath, root_str)
        rel = "" if rel == os.curdir else rel.replace(os.sep, "/")
        if rel and skipped and _under(rel, skipped):
            dirnames[:] = []
            continue
        dirnames[:] = kept_dirs(dirpath, dirnames, root)
        if rel and CONFIG_NAME in filenames:
            if len(found) < MAX_CONFIGS:
                found.append(rel)
            else:
                first_unread = first_unread or rel
                unread += 1
    return _build(root, found, root_source=root_source, unread=unread, first_unread=first_unread)


def for_paths(
    root: Path, paths: Iterable[str], *, ignore: Iterable[str] = (), root_source: str | None = None,
) -> ConfigTree:
    """The nested configs on the way down to each of `paths` (below `root`): those
    `discover` would find for them, read without walking the rest of the tree.

    A directory the walk would not enter (a `SKIP_DIRS` name, `.claude/worktrees`, a
    symbolic link, an ignored path) ends the search on that path, as it ends the walk.
    Each directory is judged once, from its parent's verdict, however many paths
    pass through it.

    Raises:
        ValueError: as `discover` does.
    """
    skipped = _clean(ignore)
    wanted: dict[str, None] = {}
    entered: dict[str, bool] = {}
    for file_path in paths:
        directory = normalize_path(str(file_path)).rpartition("/")[0]
        pending: list[str] = []
        current = directory
        while current and current not in entered:
            pending.append(current)
            current = current.rpartition("/")[0]
        inside = entered[current] if current else True
        for each in reversed(pending):
            parent, _sep, name = each.rpartition("/")
            if inside:
                inside = not (
                    name in ("", ".", "..") or name in SKIP_DIRS
                    or (parent.rpartition("/")[2], name) in SKIP_DIR_PAIRS
                    or (bool(skipped) and _under(each, skipped)) or os.path.islink(root / each)
                )
                target = root / each / CONFIG_NAME
                if inside and os.path.lexists(target) and not os.path.isdir(target):
                    wanted[each] = None
            entered[each] = inside
    return _build(root, sorted(wanted), root_source=root_source)


def load_custom(tree: ConfigTree, loaded: Loaded) -> Loaded:
    """Add each nested config's `custom-rules` to `loaded`, every rule held to the
    files below that config's directory. An entry that resolves outside the
    directory, or names a file that does not exist, is refused as the root's are
    (AAK-INTERNAL-SCANNER-FAIL against it); a rule id another file already defines
    refuses its file (`loader.load_files`)."""
    from agent_audit_kit.custom_rules.loader import _display, _inside as _resolves_inside, load_files, rule_files

    for scope in tree.scopes:
        if not scope.custom_rules:
            continue
        base = tree.root / scope.directory
        try:
            fence = base.resolve()
        except (OSError, RuntimeError):
            continue
        wanted: list[tuple[Path, str]] = []
        for entry in scope.custom_rules:
            try:
                found = rule_files(entry, base)
            except FileNotFoundError:
                loaded.refused[_display(base / entry, tree.root)] = (
                    f"custom-rules in {scope.source} names it, and it does not exist"
                )
                continue
            if not found:
                loaded.warnings.append(f"{scope.source}: custom-rules entry {entry} names no rule file")
            for path in found:
                shown = _display(Path(os.path.normpath(path)), tree.root)
                if not _resolves_inside(path, fence):
                    loaded.refused[shown] = (
                        "it resolves outside the directory of the nested config that names it, so it is not read"
                    )
                    continue
                wanted.append((path, shown))
        before = len(loaded.rules)
        load_files(wanted, loaded)
        for rule in loaded.rules[before:]:
            rule.scope = scope.directory
    return loaded
