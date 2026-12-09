"""The fuzz targets hold on every CI leg, without atheris.

`fuzz/targets.py` holds one target per reader of untrusted files; each
`fuzz/fuzz_<name>.py` hands one to atheris, which ClusterFuzzLite runs
(`.clusterfuzzlite/`, the `fuzz-pr` and `fuzz-batch` workflows). Here every
target runs over its seed corpus and a few thousand inputs a seeded mutator
derives from the seeds, so a reader change that breaks a target's property
fails the suite on every Python CI tests, not only on the 3.11 the fuzzing
image carries: the NUL byte `parse_python` let out as a ValueError took
scanners down only on 3.9 and 3.10.
"""

from __future__ import annotations

import ast
import importlib.util
import random
import re
import sys
import time
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent
FUZZ = REPO / "fuzz"
CORPUS = FUZZ / "corpus"
CFL = REPO / ".clusterfuzzlite"

#: Inputs the mutator derives for each target; the end-to-end scan is the slow one.
INPUTS = {"mcp_config_scan": 500}
DEFAULT_INPUTS = 2_000
#: libFuzzer reads seeds up to its -max_len, 4,096 bytes unless a seed is longer;
#: the one longer seed is the 4,301-digit integer past Python's digit limit.
SEED_MAX_BYTES = 4_400

# Fragments the mutator splices in: the brackets, quotes, comment markers,
# anchors and zip records the readers branch on.
_TOKENS = (
    b"{", b"}", b"[", b"]", b'"', b":", b",", b"\\", b"//", b"/*", b"*/", b"\n", b"\r", b"\x00",
    b"&a ", b"*a", b"<<: ", b"!!int ", b"- ", b"#", b"'''", b'"""', b".", b"=", b"(", b")",
    b"lambda ", b"f'{", b"\xff", b"\xed\xa0\x80", b"PK\x05\x06", b"PK\x01\x02", b"1e999", b"NaN",
)


def _load_targets() -> ModuleType:
    """`fuzz/targets.py`, imported by path (fuzz/ is no package) and registered
    before it runs, as an import would register it."""
    spec = importlib.util.spec_from_file_location("aak_fuzz_targets", FUZZ / "targets.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


targets = _load_targets()
NAMES = sorted(targets.TARGETS)


def _seeds(name: str) -> list[bytes]:
    return [path.read_bytes() for path in sorted((CORPUS / name).iterdir())]


def _mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op, pos = rng.randrange(6), rng.randint(0, len(buf))
        if op == 0 and buf:
            buf[min(pos, len(buf) - 1)] = rng.randrange(256)
        elif op == 1:
            buf[pos:pos] = rng.choice(_TOKENS)
        elif op == 2 and buf:
            del buf[pos:pos + rng.randint(1, 16)]
        elif op == 3:
            buf[pos:pos] = rng.choice(_TOKENS) * rng.randint(2, 40)
        elif op == 4 and buf:
            start = rng.randint(0, len(buf) - 1)
            buf[pos:pos] = buf[start:start + rng.randint(1, 64)]
        else:
            buf[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    return bytes(buf)


def _inputs(name: str) -> list[bytes]:
    """The seeds' mutations and some short random inputs, the same on every run."""
    rng = random.Random(f"aak-fuzz-{name}")
    seeds = _seeds(name)
    out = []
    for i in range(INPUTS.get(name, DEFAULT_INPUTS)):
        if i % 4 == 0:
            out.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 64))))
        else:
            out.append(_mutate(rng, rng.choice(seeds)))
    return out


@pytest.mark.parametrize("name", NAMES)
def test_every_target_holds_on_its_seed_corpus(name: str) -> None:
    seeds = _seeds(name)
    assert seeds, f"fuzz/corpus/{name}/ holds no seeds"
    for seed in seeds:
        assert len(seed) <= SEED_MAX_BYTES
        targets.TARGETS[name](seed)


@pytest.mark.parametrize("name", NAMES)
def test_every_target_holds_on_inputs_derived_from_its_seeds(name: str) -> None:
    target = targets.TARGETS[name]
    started = time.perf_counter()
    for data in _inputs(name):
        try:
            target(data)
        except BaseException as exc:
            raise AssertionError(f"{name} broke on {data[:200]!r}: {type(exc).__name__}: {exc}") from exc
    assert time.perf_counter() - started < 60, "keep the derived inputs to a few seconds"


def test_the_mutator_reaches_every_outcome_a_reader_has() -> None:
    """The derived inputs are not all rejected at the first byte: each reader
    returns on some, rejects some, and the JSON reader refuses some."""
    outcomes = {"read": 0, "rejected": 0, "refused": 0}
    for data in _inputs("loads_json"):
        text = data.decode("utf-8", errors="replace")
        try:
            targets._helpers.loads_json(text, None)
            outcomes["read"] += 1
        except RecursionError:
            outcomes["refused"] += 1
        except ValueError:
            outcomes["rejected"] += 1
    assert min(outcomes.values()) > 0, outcomes


def test_every_target_has_a_harness_and_a_seed_corpus() -> None:
    harnesses = {path.stem.removeprefix("fuzz_") for path in FUZZ.glob("fuzz_*.py")}
    corpora = {path.name for path in CORPUS.iterdir() if path.is_dir()}
    assert harnesses == corpora == set(NAMES)


def _calls(tree: ast.AST, dotted: str) -> list[ast.Call]:
    return [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == dotted
    ]


@pytest.mark.parametrize("name", NAMES)
def test_each_harness_imports_atheris_and_hands_it_its_target(name: str) -> None:
    """`import atheris` is what Scorecard's Fuzzing check looks for, and the
    harness instruments the target's imports and fuzzes `targets.<name>`."""
    tree = ast.parse((FUZZ / f"fuzz_{name}.py").read_text(encoding="utf-8"))
    top_imports = {alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names}
    assert "atheris" in top_imports
    instrumented = [
        node for node in tree.body
        if isinstance(node, ast.With)
        and any(ast.unparse(item.context_expr) == "atheris.instrument_imports()" for item in node.items)
    ]
    assert len(instrumented) == 1
    assert [a.name for n in instrumented[0].body if isinstance(n, ast.Import) for a in n.names] == ["targets"]
    setups = _calls(tree, "atheris.Setup")
    assert len(setups) == 1 and ast.unparse(setups[0].args[1]) == f"targets.{name}"
    assert callable(getattr(targets, name)) and targets.TARGETS[name] is getattr(targets, name)
    assert len(_calls(tree, "atheris.Fuzz")) == 1


def test_the_clusterfuzzlite_build_is_pinned_and_ships_every_harness() -> None:
    dockerfile = (CFL / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(
        r"^FROM gcr\.io/oss-fuzz-base/base-builder-python:v1@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE
    )
    assert (CFL / "project.yaml").read_text(encoding="utf-8").strip() == "language: python"
    build = (CFL / "build.sh").read_text(encoding="utf-8")
    assert "for harness in fuzz/fuzz_*.py" in build and "_seed_corpus.zip" in build
    # BuildKit reads this file in place of the root allow-list, which keeps fuzz/ out
    # of the product image; it must let the harnesses, the package and build.sh in.
    ignore = (CFL / "Dockerfile.dockerignore").read_text(encoding="utf-8").splitlines()
    assert {"*", "!agent_audit_kit", "!pyproject.toml", "!fuzz", "!.clusterfuzzlite/build.sh"} <= set(ignore)
