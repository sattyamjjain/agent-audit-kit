"""`scanner_surfaces.SCANNER_SURFACES`: which kinds of file each scanner reads.

`aak check-file` runs only `modules_for(kind)`. These tests hold the table to the
registry, to the per-client surface table, and to the scanners themselves: on a
sample of the fixture corpus, the selected scanners give exactly the findings the
whole registry gives on the same one-file root (the parity guard). The whole corpus,
and the comparison with a full scan of each fixture's root, run under
`AAK_FULL_PARITY=1` (a few minutes; run it before a release, and after a change to
a scanner's file selection).
"""

from __future__ import annotations

import importlib.util
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from agent_audit_kit import engine, filekinds, surfaces
from agent_audit_kit.fastpath import CROSS_FILE, check_file
from agent_audit_kit.scanner_surfaces import ALL, GENERIC_READERS, SCANNER_SURFACES, modules_for

REPO_ROOT = Path(__file__).resolve().parent.parent
FULL = os.environ.get("AAK_FULL_PARITY") == "1"
PER_KIND = 12


def _derive() -> object:
    spec = importlib.util.spec_from_file_location("derive_scanner_surfaces", REPO_ROOT / "scripts" / "derive_scanner_surfaces.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("derive_scanner_surfaces", module)
    spec.loader.exec_module(module)
    return module


def test_every_registered_module_is_declared() -> None:
    assert set(SCANNER_SURFACES) == {m["module"] for m in engine.scanner_manifest()}
    assert set(SCANNER_SURFACES) == engine.registered_modules()


def test_declared_kinds_exist() -> None:
    for module, kinds in SCANNER_SURFACES.items():
        assert kinds <= set(filekinds.KINDS) - {filekinds.OTHER}, module
    assert ALL == frozenset(filekinds.KINDS) - {filekinds.OTHER}
    assert GENERIC_READERS == {"secret_exposure"}


def test_no_scanner_runs_on_a_file_aak_does_not_read() -> None:
    assert modules_for(filekinds.OTHER) == frozenset()
    assert modules_for("no-such-kind") == frozenset()


def _probe(pattern: str) -> str:
    return pattern.replace("**/", "").replace("**", "d").replace("*", "probe")


READ_ROWS = [s for s in surfaces.rows(scope="project") if s.readers and s.dialect != "rules-dir"]


@pytest.mark.parametrize("surface", READ_ROWS, ids=lambda s: f"{s.client}:{s.kind}:{s.pattern}")
def test_a_rows_readers_run_on_its_kind(surface: surfaces.Surface) -> None:
    """Both tables say who reads a client file: `Surface.readers` per row and this
    table per kind. A check of the row's file runs every reader the row names."""
    assert set(surface.readers) <= modules_for(surfaces.filekind_of(surface)), surface
    kind = filekinds.classify(_probe(surface.pattern)).kind
    assert set(surface.readers) <= modules_for(kind), (surface, kind)


def test_the_selection_imports_only_what_it_runs() -> None:
    engine.reset_registry()
    try:
        regs = engine._get_registry(only_modules=frozenset({"mcp_config", "a2a_protocol"}))
        assert sorted(engine._module_of(r) for r in regs) == ["a2a_protocol", "mcp_config"]
        with pytest.raises(ValueError, match="not registered"):
            engine._build_registry(only_modules=frozenset({"no_such_scanner"}))
    finally:
        engine.reset_registry()


def test_cross_file_rules_name_their_module() -> None:
    from agent_audit_kit.rules.builtin import RULES

    for rule_id, owner in CROSS_FILE.items():
        assert rule_id in RULES
        assert owner.module in SCANNER_SURFACES, rule_id
        source = (REPO_ROOT / "agent_audit_kit" / "scanners" / f"{owner.module}.py").read_text(encoding="utf-8")
        assert rule_id in source, (rule_id, owner.module)


def _sample() -> dict[str, list[tuple[Path, Path, str]]]:
    """Corpus files by kind, `(file, root, rel)`: every one under `AAK_FULL_PARITY=1`,
    else the first `PER_KIND` of each kind in sorted order."""
    derive = _derive()
    by_kind: dict[str, list[tuple[Path, Path, str]]] = defaultdict(list)
    for root, items in derive.placed(derive.corpus_files()).items():  # type: ignore[attr-defined]
        for path, rel in items:
            kind = filekinds.classify(rel).kind
            if kind != filekinds.OTHER:
                by_kind[kind].append((path, root, rel))
    return {k: (v if FULL else v[:PER_KIND]) for k, v in sorted(by_kind.items())}


SAMPLE = _sample()


def _found(check: object) -> Counter[tuple[str, str, int | None, str]]:
    return Counter((f.rule_id, f.file_path, f.line_number, f.evidence) for f in check.result.findings)  # type: ignore[attr-defined]


@pytest.mark.parametrize("kind", sorted(SAMPLE))
def test_selection_matches_full_registry(kind: str) -> None:
    """On the shadow root a check builds, the kind's scanners find on the file what
    every scanner finds there."""
    for path, root, _rel in SAMPLE[kind]:
        selected = check_file(path, project_root=root, suppressions=False)
        everything = check_file(path, project_root=root, suppressions=False, all_scanners=True)
        assert _found(selected) == _found(everything), (path, kind)


@pytest.mark.skipif(not FULL, reason="the whole corpus against full scans: AAK_FULL_PARITY=1")
def test_check_file_matches_a_full_scan_on_the_whole_corpus() -> None:
    """Every fixture file against a full scan of its root, and of every directory
    above it: the same `(rule, line)` set, but for `CROSS_FILE` and for files
    `check-file` does not read (kind `other`: Markdown other than instruction and
    skill files, plain text)."""
    derive = _derive()
    report = derive.parity(derive.placed(derive.corpus_files(), every=True))  # type: ignore[attr-defined]
    unexplained = [row for row in report["rows"] if row["kind"] != filekinds.OTHER]
    assert unexplained == [], unexplained
