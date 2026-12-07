"""AAK-MODEL-PICKLE-001, AAK-MODEL-LOAD-001 and AAK-MODEL-REMOTE-CODE-001
(`scanners/model_artifacts.py`).

No pickle is committed for these tests and none is ever loaded: each one is
built here, with `pickle.dumps` of an object whose `__reduce__` names a
callable, or opcode by opcode, and written to `tmp_path`. The text the rules
read in Python code is written to files at run time too.
"""

from __future__ import annotations

import io
import os
import pickle
import struct
import textwrap
import zipfile
import zlib
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import model_artifacts
from agent_audit_kit.scanners._helpers import SOURCE_MAX_BYTES, collecting_refusals

PICKLE_RULE = "AAK-MODEL-PICKLE-001"
LOAD_RULE = "AAK-MODEL-LOAD-001"
REMOTE_RULE = "AAK-MODEL-REMOTE-CODE-001"
SCANNER_FAIL = "AAK-INTERNAL-SCANNER-FAIL"


class _Calls:
    """An object whose pickle imports `func` and calls it with `args`."""

    def __init__(self, func: object, *args: object) -> None:
        self.func, self.args = func, args

    def __reduce__(self) -> tuple[object, tuple[object, ...]]:
        return self.func, self.args


def _scan(root: Path) -> tuple[list, set[str], dict[str, str]]:
    with collecting_refusals() as refused:
        findings, scanned = model_artifacts.scan(root)
    return findings, scanned, dict(refused)


def _rules(findings: list, rule_id: str) -> list:
    return [f for f in findings if f.rule_id == rule_id]


# Opcodes, written out so a test can build a pickle no pickler would.
def _unicode(text: str) -> bytes:
    raw = text.encode()
    return b"\x8c" + bytes([len(raw)]) + raw  # SHORT_BINUNICODE


MEMOIZE, STACK_GLOBAL, STOP, PROTO4 = b"\x94", b"\x93", b".", b"\x80\x04"
EMPTY_TUPLE, REDUCE, POP = b")", b"R", b"0"


def _stack_global(module: str, name: str) -> bytes:
    return PROTO4 + _unicode(module) + MEMOIZE + _unicode(name) + MEMOIZE + STACK_GLOBAL + EMPTY_TUPLE + REDUCE + STOP


def _global(module: str, name: str) -> bytes:
    return f"c{module}\n{name}\n(S'x'\ntR.".encode()


def _torch_zip(members: dict[str, bytes], compression: int = zipfile.ZIP_STORED) -> bytes:
    """A zip laid out as `torch.save` lays one out: `<folder>/data.pkl` first."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return out.getvalue()


# ---------------------------------------------------------------------------
# AAK-MODEL-PICKLE-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_a_pickle_that_runs_a_command_is_reported_in_every_protocol(tmp_path: Path, protocol: int) -> None:
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"w": [1, 2.0], "x": _Calls(os.system, "id")}, protocol))
    (tmp_path / "clean.pkl").write_bytes(pickle.dumps({"w": [1, 2.0, "s"], "n": None}, protocol))
    findings, scanned, refused = _scan(tmp_path)
    reported = _rules(findings, PICKLE_RULE)
    assert [f.file_path for f in reported] == ["model.pkl"]
    assert f"{os.system.__module__}.system" in reported[0].evidence
    assert reported[0].line_number is None
    assert scanned == {"model.pkl", "clean.pkl"}
    assert refused == {}


@pytest.mark.parametrize(("module", "name"), [
    ("os", "system"), ("posix", "popen"), ("nt", "execv"), ("os", "posix_spawnp"),
    ("subprocess", "Popen"), ("subprocess", "check_output"), ("runpy", "run_path"), ("socket", "create_connection"),
    ("builtins", "eval"), ("builtins", "exec"), ("builtins", "compile"), ("builtins", "__import__"),
    ("builtins", "getattr"), ("importlib", "import_module"), ("webbrowser", "open"), ("shutil", "rmtree"),
    ("pty", "spawn"),
])
@pytest.mark.parametrize("shape", ["GLOBAL", "STACK_GLOBAL"])
def test_each_listed_callable_is_reported(tmp_path: Path, module: str, name: str, shape: str) -> None:
    data = _global(module, name) if shape == "GLOBAL" else _stack_global(module, name)
    (tmp_path / "weights.bin").write_bytes(data)
    reported = _rules(_scan(tmp_path)[0], PICKLE_RULE)
    assert len(reported) == 1 and f"{module}.{name} (at byte" in reported[0].evidence


@pytest.mark.parametrize(("module", "name", "shown"), [
    ("__builtin__", "eval", "builtins.eval"),            # Python 2 names, mapped as the unpickler maps them
    ("commands", "getoutput", "subprocess.getoutput"),
    ("_socket", "fromfd", "socket.fromfd"),
])
def test_python_2_names_are_read_as_the_unpickler_maps_them(tmp_path: Path, module: str, name: str, shown: str) -> None:
    (tmp_path / "old.pickle").write_bytes(_global(module, name))
    assert shown in _rules(_scan(tmp_path)[0], PICKLE_RULE)[0].evidence


def test_inst_is_read_like_global(tmp_path: Path) -> None:
    (tmp_path / "inst.pkl").write_bytes(b"(S'id'\nios\nsystem\n.")
    assert _rules(_scan(tmp_path)[0], PICKLE_RULE)


@pytest.mark.parametrize(("module", "name"), [
    ("collections", "OrderedDict"), ("torch._utils", "_rebuild_tensor_v2"), ("builtins", "set"),
    ("os", "getcwd"), ("numpy.core.multiarray", "_reconstruct"),
])
def test_an_import_off_the_list_is_not_reported(tmp_path: Path, module: str, name: str) -> None:
    (tmp_path / "a.pkl").write_bytes(_global(module, name))
    (tmp_path / "b.pkl").write_bytes(_stack_global(module, name))
    findings, scanned, refused = _scan(tmp_path)
    assert not findings and scanned == {"a.pkl", "b.pkl"} and refused == {}


def test_a_callable_off_the_list_is_a_stated_blind_spot(tmp_path: Path) -> None:
    """The limitation: a library function that itself runs a string as code is
    not on the list, so a pickle importing it is not reported."""
    (tmp_path / "gadget.pkl").write_bytes(_stack_global("numpy.testing._private.utils", "runstring"))
    assert not _scan(tmp_path)[0]
    assert "is not reported" in RULES[PICKLE_RULE].limitations


def test_operands_read_back_from_the_memo_are_resolved(tmp_path: Path) -> None:
    """A pickler writes a repeated module name as a memo read (BINGET); a FRAME
    may sit between the two operands. Neither hides the import."""
    data = (
        PROTO4 + _unicode("collections") + MEMOIZE + _unicode("OrderedDict") + MEMOIZE + STACK_GLOBAL + MEMOIZE
        + _unicode("os") + MEMOIZE + b"\x95" + struct.pack("<Q", 0) + _unicode("system") + MEMOIZE
        + STACK_GLOBAL + MEMOIZE + POP
        + b"h\x03" + b"h\x04" + STACK_GLOBAL + EMPTY_TUPLE + REDUCE + STOP
    )
    (tmp_path / "memo.pkl").write_bytes(data)
    reported = _rules(_scan(tmp_path)[0], PICKLE_RULE)
    assert len(reported) == 1
    assert "os.system (at byte" in reported[0].evidence


def test_memo_indexes_are_kept_as_the_unpickler_keeps_them(tmp_path: Path) -> None:
    """MEMOIZE writes at len(memo), not at the count of writes: after a PUT that
    overwrites index 0, the next MEMOIZE writes index 1. A walk that counted
    writes would read `collections` where the unpickler reads `os`."""
    data = (
        PROTO4 + _unicode("os") + MEMOIZE            # memo[0] = "os"
        + _unicode("collections") + b"q\x00"          # BINPUT 0: memo[0] = "collections"
        + _unicode("os") + MEMOIZE                    # memo[1] = "os" (len(memo) is 1)
        + _unicode("system") + MEMOIZE                # memo[2] = "system"
        + b"h\x01" + b"h\x02" + STACK_GLOBAL + EMPTY_TUPLE + REDUCE + STOP
    )
    (tmp_path / "memo.pkl").write_bytes(data)
    assert "os.system" in _rules(_scan(tmp_path)[0], PICKLE_RULE)[0].evidence


def test_an_import_the_pickle_computes_is_reported(tmp_path: Path) -> None:
    """Operands built by a reduce, not written as strings: no pickler writes one."""
    (tmp_path / "computed.pkl").write_bytes(PROTO4 + EMPTY_TUPLE + EMPTY_TUPLE + STACK_GLOBAL + STOP)
    assert "computes" in _rules(_scan(tmp_path)[0], PICKLE_RULE)[0].evidence


def test_a_pytorch_zip_file_reads_its_data_pkl(tmp_path: Path) -> None:
    evil = pickle.dumps({"w": _Calls(eval, "1")}, protocol=2)
    clean = pickle.dumps({"w": [0.0] * 4}, protocol=2)
    (tmp_path / "evil.pt").write_bytes(_torch_zip({"evil/data.pkl": evil, "evil/data/0": b"\0" * 16, "evil/version": b"3\n"}))
    (tmp_path / "clean.pth").write_bytes(_torch_zip({"clean/data.pkl": clean, "clean/version": b"3\n"}))
    (tmp_path / "deflated.ckpt").write_bytes(_torch_zip({"m/data.pkl": evil}, zipfile.ZIP_DEFLATED))
    findings, scanned, refused = _scan(tmp_path)
    assert sorted(f.file_path for f in _rules(findings, PICKLE_RULE)) == ["deflated.ckpt", "evil.pt"]
    assert "evil/data.pkl: the pickle imports builtins.eval" in _rules(findings, PICKLE_RULE)[1].evidence
    assert scanned == {"clean.pth", "deflated.ckpt", "evil.pt"} and refused == {}


def test_other_zip_members_are_a_stated_blind_spot(tmp_path: Path) -> None:
    evil = pickle.dumps(_Calls(os.system, "id"))
    (tmp_path / "model.pt").write_bytes(_torch_zip({"m/data.pkl": pickle.dumps([1]), "m/extra.pkl": evil, "data.pkl": evil}))
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings and refused == {}
    assert "only members named `<folder>/data.pkl`" in RULES[PICKLE_RULE].limitations


def test_consecutive_pickles_are_read_in_turn(tmp_path: Path) -> None:
    """The format before PyTorch 1.6: several pickles, then raw storage bytes."""
    data = pickle.dumps(0x1950A86A20F9469CFC6C, 2) + pickle.dumps({"protocol_version": 1001}, 2)
    data += pickle.dumps({"w": _Calls(os.system, "id")}, 2) + b"\xff" * 64
    (tmp_path / "legacy.pt").write_bytes(data)
    assert _rules(_scan(tmp_path)[0], PICKLE_RULE)


def test_the_walk_stops_at_joblib_s_raw_array_bytes(tmp_path: Path) -> None:
    """A stated blind spot: joblib writes an array's bytes inside the stream, and
    the walk stops at the first byte that is not an opcode."""
    raw_array = b"\xff\xfe" * 8
    (tmp_path / "before.joblib").write_bytes(PROTO4 + _global("os", "system")[:-1] + raw_array + STOP)
    (tmp_path / "after.joblib").write_bytes(PROTO4 + b"]" + raw_array + _global("os", "system"))
    findings, scanned, refused = _scan(tmp_path)
    assert [f.file_path for f in _rules(findings, PICKLE_RULE)] == ["before.joblib"]
    assert scanned == {"before.joblib", "after.joblib"} and refused == {}
    assert "anything after the first array" in RULES[PICKLE_RULE].limitations


def test_compressed_files_and_other_formats_are_stated_blind_spots(tmp_path: Path) -> None:
    evil = pickle.dumps(_Calls(os.system, "id"))
    (tmp_path / "model.joblib").write_bytes(zlib.compress(evil))
    for name in ("model.safetensors", "model.onnx", "model.keras", "model.h5", "model.npy"):
        (tmp_path / name).write_bytes(evil)
    assert _scan(tmp_path) == ([], set(), {})
    limitations = RULES[PICKLE_RULE].limitations
    assert "a compressed joblib file is not read" in limitations
    assert "Safetensors, ONNX, Keras and TensorFlow files are not read" in limitations


@pytest.mark.parametrize("content", [
    b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 1\n",
    bytes(range(256)) * 4,
    b"\x00" * 64,
    b"",
])
def test_files_that_are_not_pickles_are_skipped(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "pytorch_model.bin").write_bytes(content)
    assert _scan(tmp_path) == ([], set(), {})


def test_more_than_five_imports_are_counted_not_listed(tmp_path: Path) -> None:
    data = b"".join(_global(m, n)[:-1] + b"0" for m, n in [
        ("os", "system"), ("os", "popen"), ("builtins", "eval"), ("builtins", "exec"),
        ("subprocess", "run"), ("socket", "socket"), ("pty", "spawn"),
    ]) + STOP
    (tmp_path / "many.pkl").write_bytes(data)
    evidence = _rules(_scan(tmp_path)[0], PICKLE_RULE)[0].evidence
    assert evidence.count("(at byte") == 5 and ", and 2 more;" in evidence


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_named_like_a_model_is_skipped_without_waiting(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "model.pkl")
    assert _scan(tmp_path) == ([], set(), {})


def test_vendored_trees_are_skipped(tmp_path: Path) -> None:
    for folder in ("node_modules/pkg", ".venv/lib", ".claude/worktrees/w"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "model.pkl").write_bytes(_global("os", "system"))
    assert _scan(tmp_path) == ([], set(), {})


# The caps. Each limit is pinned to the number the limitation states, and its
# edge is tested with the limit lowered, so no test writes 5,000,000 opcodes.


def test_the_caps_are_the_ones_the_limitation_states() -> None:
    limitations = RULES[PICKLE_RULE].limitations
    assert model_artifacts.MAX_MODEL_BYTES == 64 * 1024 * 1024 and "A file over 64 MiB is not read" in limitations
    assert model_artifacts.MAX_PICKLE_OPCODES == 5_000_000 and "past 5,000,000 opcodes" in limitations
    assert model_artifacts.MAX_ZIP_DIRECTORY_BYTES == 4 * 1024 * 1024
    assert "central directory is over 4 MiB" in limitations
    assert "over 64 MiB once decompressed" in limitations


def test_a_file_over_the_size_cap_is_not_read(tmp_path: Path) -> None:
    """Sparse files: only the size matters, so no 64 MiB is written."""
    for name, size in (("at_cap.pkl", model_artifacts.MAX_MODEL_BYTES), ("over_cap.pkl", model_artifacts.MAX_MODEL_BYTES + 1)):
        with open(tmp_path / name, "wb") as handle:
            handle.write(_global("os", "system"))
            handle.truncate(size)
    findings, scanned, refused = _scan(tmp_path)
    assert [f.file_path for f in _rules(findings, PICKLE_RULE)] == ["at_cap.pkl"]
    assert refused == {}  # over the cap by its size: skipped as stated, not refused


@pytest.mark.parametrize(("padding", "reported", "refused"), [(10, True, False), (11, False, True)])
def test_the_opcode_cap_edge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, padding: int, reported: bool, refused: bool) -> None:
    """With the cap at 12: PROTO, then the padding POPs, then the GLOBAL. With 10
    POPs the import is the 12th opcode, the last the cap allows, and is reported
    (the cap then stops the walk, which costs no refusal once an import is found);
    with 11 it is the 13th, and the file is refused as not read."""
    monkeypatch.setattr(model_artifacts, "MAX_PICKLE_OPCODES", 12)
    (tmp_path / "model.pkl").write_bytes(b"\x80\x02" + POP * padding + _global("os", "system"))
    findings, _scanned, refusals = _scan(tmp_path)
    assert bool(_rules(findings, PICKLE_RULE)) is reported
    assert bool(refusals) is refused
    if refused:
        assert "past 12 opcodes" in next(iter(refusals.values()))


def test_an_import_found_before_a_cap_is_reported_not_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_artifacts, "MAX_PICKLE_OPCODES", 20)
    (tmp_path / "model.pkl").write_bytes(_global("os", "system")[:-1] + POP * 100 + STOP)
    findings, _scanned, refused = _scan(tmp_path)
    assert _rules(findings, PICKLE_RULE) and refused == {}


def test_a_memo_index_no_pickler_writes_is_refused(tmp_path: Path) -> None:
    """Every pickler writes the next free index. A BINPUT far past the objects
    stored so far would make the walk size its index table to the pickle's choice."""
    (tmp_path / "model.pkl").write_bytes(PROTO4 + b"N" + b"r" + struct.pack("<I", 4_000_000) + _global("os", "system"))
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings
    assert "memo index no pickler writes" in refused[str(tmp_path / "model.pkl")]


def test_the_refusal_reaches_the_scan_as_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_artifacts, "MAX_PICKLE_OPCODES", 3)
    (tmp_path / "model.pkl").write_bytes(b"\x80\x02" + POP * 10 + _global("os", "system"))
    result = run_scan(project_root=tmp_path, rules=[PICKLE_RULE])
    assert [(f.rule_id, f.file_path) for f in result.findings] == [(SCANNER_FAIL, "model.pkl")]


def test_a_zip_directory_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = _torch_zip({f"m/data/{i}": b"" for i in range(40)} | {"m/data.pkl": _global("os", "system")})
    (tmp_path / "model.pt").write_bytes(data)
    monkeypatch.setattr(model_artifacts, "MAX_ZIP_DIRECTORY_BYTES", 1024)
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings and "central directory is over 1,024 bytes" in refused[str(tmp_path / "model.pt")]
    monkeypatch.setattr(model_artifacts, "MAX_ZIP_DIRECTORY_BYTES", 1 << 20)
    assert _rules(_scan(tmp_path)[0], PICKLE_RULE)


def test_a_data_pkl_over_the_cap_once_decompressed_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A deflated member that grows past the cap: the zip itself is small."""
    member = b"\x80\x02" + POP * 50_000 + _global("os", "system")
    (tmp_path / "model.pt").write_bytes(_torch_zip({"m/data.pkl": member}, zipfile.ZIP_DEFLATED))
    monkeypatch.setattr(model_artifacts, "MAX_MODEL_BYTES", 20_000)
    assert (tmp_path / "model.pt").stat().st_size < 20_000
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings and "over 20,000 bytes decompressed" in refused[str(tmp_path / "model.pt")]


def test_a_zip_zipfile_cannot_read_is_refused(tmp_path: Path) -> None:
    (tmp_path / "model.pt").write_bytes(b"PK\x03\x04" + b"\x00" * 40)
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings and "zip archive" in refused[str(tmp_path / "model.pt")]
    assert "or that Python's `zipfile` cannot read" in RULES[PICKLE_RULE].limitations


def test_a_file_that_grows_past_the_cap_when_read_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Its size said it was under the cap; the read found more."""
    (tmp_path / "model.pkl").write_bytes(_global("os", "system") + b"0" * 100)
    real_stat = os.stat

    def small_stat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        result = real_stat(path, *args, **kwargs)  # type: ignore[arg-type]
        if str(path).endswith("model.pkl"):
            return os.stat_result((result.st_mode, *result[1:6], 10, *result[7:]))
        return result

    monkeypatch.setattr(model_artifacts, "MAX_MODEL_BYTES", 50)
    monkeypatch.setattr(model_artifacts.os, "stat", small_stat)
    findings, _scanned, refused = _scan(tmp_path)
    assert not findings and "when read" in refused[str(tmp_path / "model.pkl")]


# ---------------------------------------------------------------------------
# AAK-MODEL-LOAD-001
# ---------------------------------------------------------------------------


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


def _loads(root: Path, files: dict[str, str]) -> list[tuple[str, int, str]]:
    _write(root, files)
    return [(f.file_path, f.line_number, f.evidence) for f in _rules(_scan(root)[0], LOAD_RULE)]


TORCH_LOAD = "import torch\n\n\ndef restore(path):\n    return torch.load(path)\n"


@pytest.mark.parametrize(("manifest", "reported", "named"), [
    ({"requirements.txt": "torch>=2.6\n"}, False, ""),
    ({"requirements.txt": "torch==2.6.0\n"}, False, ""),
    ({"requirements-gpu.txt": "torch>=2.7,<3\n"}, False, ""),
    ({"pyproject.toml": '[project]\nname = "m"\ndependencies = ["torch>=2.6.0"]\n'}, False, ""),
    ({"requirements.txt": "torch==2.5.1\n"}, True, "requirements.txt declares torch as 'torch==2.5.1'"),
    ({"requirements.txt": "torch>=2.0\n"}, True, "which admits releases below 2.6.0"),
    ({"requirements.txt": "torch\n"}, True, "which states no version AAK can read"),
    ({"requirements.txt": "numpy\n"}, True, "the project declares no torch version AAK reads"),
    ({}, True, "the project declares no torch version AAK reads"),
    ({"setup.py": "install_requires=['torch>=2.6']\n"}, True, "declares no torch version AAK reads"),
    ({"requirements.txt": "torch>=2.6\n", "uv.lock": '[[package]]\nname = "torch"\nversion = "2.5.0"\n'},
     True, "uv.lock resolves torch 2.5.0"),
    ({"requirements.txt": "torch==2.4.0\n", "poetry.lock": '[[package]]\nname = "torch"\nversion = "2.6.0"\n'},
     False, ""),
])
def test_torch_load_without_weights_only_is_judged_by_the_declared_torch(
    tmp_path: Path, manifest: dict[str, str], reported: bool, named: str,
) -> None:
    found = _loads(tmp_path, {"app.py": TORCH_LOAD, **manifest})
    assert bool(found) is reported
    if reported:
        assert found[0][:2] == ("app.py", 5) and named in found[0][2]


def test_the_nearest_directory_that_names_torch_decides(tmp_path: Path) -> None:
    found = _loads(tmp_path, {
        "requirements.txt": "torch==2.4.0\n",
        "train.py": TORCH_LOAD,
        "serve/requirements.txt": "torch>=2.6\n",
        "serve/app/api.py": TORCH_LOAD,
        "tools/requirements.txt": "click\n",
        "tools/convert.py": TORCH_LOAD,
    })
    assert sorted((path, line) for path, line, _ in found) == [("tools/convert.py", 5), ("train.py", 5)]


@pytest.mark.parametrize("call", [
    "torch.load(path, weights_only=False)",
    "torch.load(path, map_location='cpu', weights_only=False)",
    "torch.load(path, pickle_module=pickle)",
    "torch.load(path, None, pickle)",
    "torch.serialization.load(path, weights_only=False)",
])
def test_torch_load_that_unpickles_on_any_torch_is_reported(tmp_path: Path, call: str) -> None:
    source = f"import pickle\nimport torch\nimport torch.serialization\n\nmodel = {call}\n"
    assert _loads(tmp_path, {"app.py": source, "requirements.txt": "torch>=2.6\n"})


@pytest.mark.parametrize("call", [
    "torch.load(path, weights_only=True)",
    "torch.load(path, weights_only=SAFE)",
    "torch.load(path, **options)",
    "torch.load(path, pickle_module=None)",
])
def test_torch_load_that_cannot_unpickle_or_is_not_judged_is_quiet(tmp_path: Path, call: str) -> None:
    source = f"import torch\n\nmodel = {call}\n"
    assert not _loads(tmp_path, {"app.py": source, "requirements.txt": "torch>=2.6\n"})


@pytest.mark.parametrize("source", [
    "import torch as t\n\nm = t.load(path, weights_only=False)\n",
    "from torch import load\n\nm = load(path, weights_only=False)\n",
    "from torch import load as restore\n\nm = restore(path, weights_only=False)\n",
])
def test_a_loader_is_recognised_by_the_name_it_is_imported_under(tmp_path: Path, source: str) -> None:
    assert _loads(tmp_path, {"app.py": source})


@pytest.mark.parametrize(("call", "reported"), [
    ("np.load(path, allow_pickle=True)", True),
    ("np.load(path, None, True)", True),
    ("np.load(path)", False),
    ("np.load(path, allow_pickle=False)", False),
    ("np.load('arrays.npy', allow_pickle=True)", False),
    ("np.load(Path('data') / 'arrays.npy', allow_pickle=True)", False),
    ("np.load(os.path.join('data', 'arrays.npz'), allow_pickle=True)", False),
    ("np.load(f'data/{name}.npy', allow_pickle=True)", True),
    ("joblib.load(model_path)", True),
    ("joblib.load(self.model_path)", True),
    ("joblib.load('model.joblib')", False),
    ("pd.read_pickle(source)", True),
    ("pd.read_pickle(filepath_or_buffer=source)", True),
    ("pd.read_pickle(Path('cache.pkl'))", False),
])
def test_numpy_joblib_and_pandas_loads(tmp_path: Path, call: str, reported: bool) -> None:
    source = (
        "import os\nfrom pathlib import Path\n\nimport joblib\nimport numpy as np\nimport pandas as pd\n\n"
        f"value = {call}\n"
    )
    found = _loads(tmp_path, {"app.py": source})
    assert bool(found) is reported
    if reported:
        assert found[0][1] == 8


def test_text_that_only_mentions_a_load_is_not_read(tmp_path: Path) -> None:
    source = '"""Never call torch.load(path, weights_only=False)."""\nimport torch\n\nNOTE = "joblib.load(x)"\n'
    assert not _loads(tmp_path, {"doc.py": source})


def test_load_blind_spots_are_stated(tmp_path: Path) -> None:
    """A loader assigned to another name, a notebook, and a file over the source cap."""
    _write(tmp_path, {
        "alias.py": "import torch\n\nload = torch.load\nmodel = load(path, weights_only=False)\n",
        "nb.ipynb": '{"cells": [{"cell_type": "code", "source": ["import torch\\n", '
                    '"m = torch.load(p, weights_only=False)"]}]}',
    })
    padding = "#" * (SOURCE_MAX_BYTES + 1 - len(TORCH_LOAD)) + "\n"
    (tmp_path / "big.py").write_bytes((padding + TORCH_LOAD).encode("utf-8"))
    assert not _rules(_scan(tmp_path)[0], LOAD_RULE)
    limitations = RULES[LOAD_RULE].limitations
    assert SOURCE_MAX_BYTES == 512_000 and "a Python file over 512,000 bytes is not read" in limitations
    assert "(`load = torch.load`)" in limitations and "not notebooks (`.ipynb`)" in limitations


def test_a_file_at_the_source_cap_is_read(tmp_path: Path) -> None:
    padding = "#" * (SOURCE_MAX_BYTES - 1 - len(TORCH_LOAD)) + "\n"
    (tmp_path / "big.py").write_bytes((padding + TORCH_LOAD).encode("utf-8"))
    assert (tmp_path / "big.py").stat().st_size == SOURCE_MAX_BYTES
    assert _rules(_scan(tmp_path)[0], LOAD_RULE)


# ---------------------------------------------------------------------------
# AAK-MODEL-REMOTE-CODE-001
# ---------------------------------------------------------------------------

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _remote(root: Path, source: str, name: str = "app.py") -> list:
    _write(root, {name: source})
    return _rules(_scan(root)[0], REMOTE_RULE)


@pytest.mark.parametrize(("call", "shown"), [
    ("AutoModelForCausalLM.from_pretrained('org/model', trust_remote_code=True)", "from_pretrained() sets"),
    ("AutoTokenizer.from_pretrained(name, trust_remote_code=True)", "from_pretrained() sets"),
    ("AutoConfig.from_pretrained('org/model', trust_remote_code=True)", "from 'org/model'"),
    ("pipeline('text-generation', model='org/model', trust_remote_code=True)", "from 'org/model'"),
    ("pipeline('text-generation', 'org/model', trust_remote_code=True)", "from 'org/model'"),
    ("load_dataset('org/data', trust_remote_code=True)", "load_dataset() sets"),
    ("SentenceTransformer('org/embed', trust_remote_code=True)", "SentenceTransformer() sets"),
    ("LLM(model='org/model', trust_remote_code=True)", "LLM() sets"),
    ("dict(trust_remote_code=True)", "dict() sets"),
])
def test_trust_remote_code_true_is_reported(tmp_path: Path, call: str, shown: str) -> None:
    found = _remote(tmp_path, f"model = {call}\n")
    assert len(found) == 1 and found[0].line_number == 1
    assert shown in found[0].evidence and "no revision pins a commit" in found[0].evidence


def test_the_evidence_says_whether_revision_pins_a_commit(tmp_path: Path) -> None:
    source = (
        f"a = AutoModel.from_pretrained('org/m', revision='{COMMIT}', trust_remote_code=True)\n"
        "b = AutoModel.from_pretrained('org/m', revision='main', trust_remote_code=True)\n"
        f"c = pipeline('t', model_kwargs={{'trust_remote_code': True, 'revision': '{COMMIT}'}})\n"
    )
    found = _remote(tmp_path, source)
    assert [(f.line_number, "revision pins commit 0123456789ab" in f.evidence) for f in found] == [
        (1, True), (2, False), (3, True),
    ]


def test_a_mapping_that_sets_the_option_is_reported(tmp_path: Path) -> None:
    source = "KW = {\n    'device_map': 'auto',\n    'trust_remote_code': True,\n}\nm = AutoModel.from_pretrained(n, **KW)\n"
    found = _remote(tmp_path, source)
    assert [f.line_number for f in found] == [1] and "a mapping sets" in found[0].evidence


@pytest.mark.parametrize("source", [
    "m = AutoModel.from_pretrained('org/m', trust_remote_code=False)\n",
    "m = AutoModel.from_pretrained('org/m')\n",
    "KW = {'trust_remote_code': False}\n",
    '"""Pass trust_remote_code=True only after review."""\nNOTE = "trust_remote_code=True"\n',
])
def test_remote_code_off_or_only_mentioned_is_quiet(tmp_path: Path, source: str) -> None:
    assert not _remote(tmp_path, source)


def test_remote_code_blind_spots_are_stated(tmp_path: Path) -> None:
    _write(tmp_path, {
        "variable.py": "TRUST = True\nm = AutoModel.from_pretrained('org/m', trust_remote_code=TRUST)\n",
        "train.yaml": "base_model: org/m\ntrust_remote_code: true\n",
        "serve.sh": "vllm serve org/m --trust-remote-code\n",
        "nb.ipynb": '{"cells": [{"source": ["m = AutoModel.from_pretrained(\'o/m\', trust_remote_code=True)"]}]}',
    })
    assert not _rules(_scan(tmp_path)[0], REMOTE_RULE)
    limitations = RULES[REMOTE_RULE].limitations
    assert "set from a variable" in limitations and "`--trust-remote-code`" in limitations
    assert "`trust_remote_code: true`" in limitations and "not notebooks (`.ipynb`)" in limitations


# ---------------------------------------------------------------------------
# The scanner as a whole
# ---------------------------------------------------------------------------


def test_the_scanner_is_registered_and_reports_through_run_scan(tmp_path: Path) -> None:
    (tmp_path / "model.pkl").write_bytes(pickle.dumps(_Calls(os.system, "id")))
    _write(tmp_path, {
        "app.py": "import torch\nfrom transformers import AutoModel\n\n"
                  "m = AutoModel.from_pretrained('o/m', trust_remote_code=True)\nw = torch.load(p, weights_only=False)\n",
        "other.py": "import json\n",
    })
    result = run_scan(project_root=tmp_path, rules=[PICKLE_RULE, LOAD_RULE, REMOTE_RULE])
    assert sorted((f.rule_id, f.file_path, f.line_number) for f in result.findings) == [
        (LOAD_RULE, "app.py", 5), (PICKLE_RULE, "model.pkl", None), (REMOTE_RULE, "app.py", 4),
    ]
    assert model_artifacts.scan(tmp_path)[1] == {"app.py", "model.pkl"}


def test_the_rules_carry_their_references() -> None:
    for rule_id in (PICKLE_RULE, LOAD_RULE, REMOTE_RULE):
        rule = RULES[rule_id]
        assert rule.owasp_agentic_references == ["ASI04", "ASI05"] and not rule.owasp_mcp_references
        assert "LLM03:2025" in rule.owasp_llm_references and "AML.T0011.000" in rule.atlas_references
    assert RULES[PICKLE_RULE].atlas_references == ["AML.T0011.000", "AML.T0148"]
    assert RULES[PICKLE_RULE].owasp_llm_references == ["LLM03:2025", "LLM04:2025"]
    assert RULES[PICKLE_RULE].severity is Severity.CRITICAL


def test_no_pickle_is_committed_with_the_tests() -> None:
    fixtures = Path(__file__).parent / "fixtures"
    found = [
        path for path in fixtures.rglob("*")
        if path.suffix.lower() in model_artifacts.MODEL_SUFFIXES and path.is_file()
        and (path.read_bytes()[:1] in (b"\x80", b"c", b"(", b"]", b"}") or path.read_bytes()[:4] == b"PK\x03\x04")
    ]
    assert not found, found

