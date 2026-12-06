"""Propose `scanner_surfaces.SCANNER_SURFACES`, and compare `aak check-file` with a full scan.

The corpus is every tracked file under `tests/fixtures/` and `examples/`. Each file
is placed under the project root `fastpath.find_project_root` gives it inside its
corpus directory, and classified there (`filekinds.classify`).

Default: run every scanner on a one-file root for each corpus file and print, per
scanner module, the kinds of the files it read or reported on, joined with the
kinds of the client paths `surfaces.CLIENTS` names it as reading. Review the output
and commit it into `agent_audit_kit/scanner_surfaces.py`: the script proposes, the
parity test enforces.

`--other`: the corpus files of kind `other` some scanner read or reported on,
grouped by name, to find kinds `filekinds.GENERIC_ROWS` is missing.

`--parity`: for every root, a full `run_scan` of the root, then `fastpath.check_file`
on each classified file under it; prints every file whose `(rule, line)` set differs,
both ways, and the totals. `--every-root` judges each file under every directory
above it as well (much slower). `--json FILE` writes the rows. A rule a check does
not run (`fastpath.CROSS_FILE_RULES`) is left out of the comparison, and a finding
a check misses of a rule it runs on the file alone (`fastpath.PARTIAL_RULES`) is
counted apart.

Usage:
    PYTHONPATH=. python scripts/derive_scanner_surfaces.py [--other | --parity [--every-root] [--json FILE]]
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORPUS = ("tests/fixtures", "examples")


def corpus_files(repo: Path = REPO) -> list[Path]:
    """Every tracked file under the corpus directories, sorted."""
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", *CORPUS], cwd=repo, capture_output=True, check=True,
    ).stdout.decode("utf-8", "surrogateescape")
    return sorted(repo / name for name in out.split("\0") if name and (repo / name).is_file()
                  and not (repo / name).is_symlink())


def placed(files: list[Path], repo: Path = REPO, *, every: bool = False) -> dict[Path, list[tuple[Path, str]]]:
    """Each file under its root, by root: `(file, rel)`.

    The root is the one `find_project_root` gives the file inside its corpus
    directory; with `every`, each directory from the file's own up to the corpus
    directory's children is a root too, so a fixture is also judged as part of the
    larger trees around it, with the files beside it in play.
    """
    from agent_audit_kit.fastpath import find_project_root

    by_root: dict[Path, list[tuple[Path, str]]] = defaultdict(list)
    for path in files:
        base = next(repo / c for c in CORPUS if (repo / c) in path.parents)
        roots = {find_project_root(path, stop=base)}
        if every:
            roots |= {d for d in path.parents if base in d.parents}
        for root in sorted(roots):
            by_root[root].append((path, path.relative_to(root).as_posix()))
    return dict(sorted(by_root.items()))


def _probe_path(pattern: str) -> str:
    return pattern.replace("**/", "").replace("**", "d").replace("*", "probe")


def table_kinds() -> dict[str, set[str]]:
    """Per module, the kinds of the client paths `surfaces.CLIENTS` names it as reading."""
    from agent_audit_kit import filekinds, surfaces

    out: dict[str, set[str]] = defaultdict(set)
    for surface in surfaces.rows(scope="project"):
        if not surface.readers or surface.dialect == "rules-dir":
            continue
        kind = filekinds.classify(_probe_path(surface.pattern)).kind
        for module in surface.readers:
            out[module].add(kind)
    return out


_HELPER_IMPORT_RE = re.compile(r"agent_audit_kit\.scanners\.(_[a-z0-9_]+)|from \.(_[a-z0-9_]+) import")
_OWNERS: dict[str, set[str]] = {}


def _code_literals(path: Path) -> set[str]:
    """The string literals in a module's code, docstrings left out (comments never parse)."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    prose = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    return {
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in prose
    }


def rule_owners() -> dict[str, set[str]]:
    """Each rule id to the registered modules whose code, or a `_` helper's they
    import, holds it as a string literal: a scanner that lists a file only when it
    reports on it is still credited with reading that file's kind."""
    if _OWNERS:
        return _OWNERS
    from agent_audit_kit import engine
    from agent_audit_kit.rules.builtin import RULES

    scanners = REPO / "agent_audit_kit" / "scanners"
    for module in engine.registered_modules():
        path = scanners / f"{module}.py"
        literals = _code_literals(path)
        for a, b in _HELPER_IMPORT_RE.findall(path.read_text(encoding="utf-8")):
            helper = scanners / f"{a or b}.py"
            if helper.is_file():
                literals |= _code_literals(helper)
        for rule_id in literals & set(RULES):
            _OWNERS.setdefault(rule_id, set()).add(module)
    return _OWNERS


def observe(by_root: dict[Path, list[tuple[Path, str]]]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """`(kinds per module, modules per other-kind file)`: every scanner run on each
    file's shadow root as `check_file` builds it (the file and its context)."""
    from agent_audit_kit import filekinds
    from agent_audit_kit.fastpath import FileCheckError, check_file

    kinds: dict[str, set[str]] = defaultdict(set)
    other: dict[str, set[str]] = defaultdict(set)
    for root, items in by_root.items():
        for path, rel in items:
            kind = filekinds.classify(rel).kind
            try:
                if kind == filekinds.OTHER:
                    # check_file never runs on `other`; run it as the nearest kind
                    # would be, to see who reads such a file in a full scan.
                    check = _as_other(path, root, rel)
                else:
                    check = check_file(path, project_root=root, all_scanners=True, suppressions=False)
            except FileCheckError:
                continue
            modules = set(check.read_by)
            owners = rule_owners()
            for finding in check.result.findings:
                if finding.file_path == rel:
                    modules |= owners.get(finding.rule_id, {"<unattributed>"})
            for module in modules:
                if kind == filekinds.OTHER:
                    other[rel].add(module)
                else:
                    kinds[module].add(kind)
    return kinds, other


def _as_other(path: Path, root: Path, rel: str) -> object:
    """A one-file run of every scanner on a file `check_file` would not check."""
    from agent_audit_kit import engine
    from agent_audit_kit.fastpath import FileCheck

    shadow = Path(tempfile.mkdtemp(prefix="aak-derive-"))
    try:
        dest = shadow.joinpath(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        read: dict[str, set[str]] = {}
        result = engine._scan(shadow, files_read=read)
    finally:
        shutil.rmtree(shadow, ignore_errors=True)
    read_by = tuple(sorted(m for m, files in read.items() if rel in files))
    return FileCheck(str(path), root, "other", False, "", (), (), result, rel, read_by=read_by)


def parity(by_root: dict[Path, list[tuple[Path, str]]]) -> dict[str, object]:
    """Compare `check_file` with a full scan of each root, file by file.

    A row is a file whose sets differ beyond what `fastpath.CROSS_FILE` states: a
    finding of a rule a check does not run is left out of both sides, and a finding
    a check misses of a rule it runs on the file alone (`PARTIAL_RULES`) is counted
    in `partialMisses`, not as a mismatch. A finding a check reports that the scan
    does not is always a mismatch.
    """
    from agent_audit_kit import engine, filekinds
    from agent_audit_kit.fastpath import CROSS_FILE_RULES, PARTIAL_RULES, check_file

    rows: list[dict[str, object]] = []
    compared = with_findings = partial_misses = 0
    started = time.monotonic()
    for root, items in by_root.items():
        full = engine.run_scan(root)
        on: dict[str, set[tuple[str, int | None]]] = defaultdict(set)
        for f in full.findings:
            on[f.file_path].add((f.rule_id, f.line_number))
        for path, rel in items:
            kind = filekinds.classify(rel)
            expected = {x for x in on.get(rel, set()) if x[0] not in CROSS_FILE_RULES}
            cross = sorted({x[0] for x in on.get(rel, set()) if x[0] in CROSS_FILE_RULES})
            if kind.kind == filekinds.OTHER and not expected:
                continue
            check = check_file(path, project_root=root, suppressions=False)
            got = {(f.rule_id, f.line_number) for f in check.result.findings if f.file_path == rel}
            compared += 1
            with_findings += bool(expected)
            missing = {x for x in expected - got if x[0] not in PARTIAL_RULES}
            partial_misses += len(expected - got) - len(missing)
            if missing or got - expected:
                rows.append({
                    "root": root.relative_to(REPO).as_posix(), "rel": rel, "kind": check.kind,
                    "checked": check.checked, "missing": sorted(map(list, missing)),
                    "extra": sorted(map(list, got - expected)), "crossFile": cross,
                })
    return {
        "roots": len(by_root), "compared": compared, "withFindings": with_findings,
        "mismatches": len(rows), "partialMisses": partial_misses,
        "seconds": round(time.monotonic() - started, 1), "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--other", action="store_true")
    mode.add_argument("--parity", action="store_true")
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument(
        "--every-root", action="store_true",
        help="with --parity, also judge each file under every directory above it in the corpus",
    )
    args = parser.parse_args(argv)
    sys.path.insert(0, str(REPO))
    by_root = placed(corpus_files(), every=args.every_root)
    if args.parity:
        report = parity(by_root)
        for row in report["rows"]:  # type: ignore[attr-defined]
            print(json.dumps(row))
        print(json.dumps({k: v for k, v in report.items() if k != "rows"}))
        if args.json:
            args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return 0
    kinds, other = observe(by_root)
    if args.other:
        for rel, modules in sorted(other.items()):
            print(f"{rel}: {', '.join(sorted(modules))}")
        return 0
    for module, observed in table_kinds().items():
        kinds[module] |= observed
    from agent_audit_kit import engine

    for module in sorted(engine.registered_modules()):
        print(f'    "{module}": frozenset({sorted(kinds.get(module, set()))!r}),')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
