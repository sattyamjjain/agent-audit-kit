"""Model artifacts: AAK-MODEL-PICKLE-001, AAK-MODEL-LOAD-001 and AAK-MODEL-REMOTE-CODE-001.

Model weights and fitted estimators are shipped as pickles more often than not:
PyTorch's `torch.save` writes a zip whose `<folder>/data.pkl` is a pickle (older
releases wrote the pickles bare), joblib and pandas write pickles, and a `.bin`
from a model hub is usually one of those. Unpickling calls whatever callable the
pickle imports, so a model file is code. Three rules read that surface:

* AAK-MODEL-PICKLE-001 reads committed `.pkl .pickle .pt .pth .bin .ckpt .joblib`
  files. Nothing is unpickled: the bytes are walked with the opcode table of the
  standard library's `pickletools`, and each import the pickle names (`GLOBAL`
  and `INST` write it in their argument, `STACK_GLOBAL` takes the two strings
  below it on the stack) is compared with a short list of callables that run
  commands or code. The walk does not use `pickletools.genops`, which decodes
  every argument: a protocol-0 integer is decoded with `int()`, quadratic in its
  digits on a Python with no digit limit, and a failed decode would end the walk
  where the unpickler may go on. Only lengths and the strings an import can use
  are read here.
* AAK-MODEL-LOAD-001 reads Python code that loads a file through pickle: a
  `torch.load` allowed to unpickle (torch 2.6 made `weights_only=True` the
  default, so a call that sets nothing is judged by the torch the project
  declares, read through `_dependency_pins` as the CVE pins read it), and the
  numpy, joblib and pandas loads of a path the code does not fix.
* AAK-MODEL-REMOTE-CODE-001 reads Python code that sets `trust_remote_code` to
  `True`, which makes Hugging Face libraries run the Python files a model or
  dataset repository ships.

`STACK_GLOBAL` reads its operands from the stack, and a pickle can put them
there from its memo, so the walk keeps the memo as far as imports need it: for
each index, whether it holds a string, and the text only of strings that could
name a callable on the list. Every pickler writes the next free index, so an
index past the number of objects stored so far is one no pickler writes; such a
pickle is refused rather than walked with an index table it chose the size of.
Two operands the walk cannot read as strings (a value a reduce built, say) are
reported as a computed import: a pickler never writes one.

One `os.walk` per scan finds both kinds of file; each Python file is parsed
once and walked with `ast.walk`, which keeps its own queue.
"""

from __future__ import annotations

import ast
import codecs
import errno
import io
import os
import pickletools
import re
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import NamedTuple

from _compat_pickle import IMPORT_MAPPING, NAME_MAPPING

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._dependency_pins import (
    DependencyPin,
    pinned_dependency,
    read_lockfile,
    read_manifest,
)
from agent_audit_kit.scanners._helpers import (
    _READ_FLAGS,
    SOURCE_MAX_BYTES,
    FileNotRead,
    kept_dirs,
    make_finding,
    parse_python,
    read_bytes_capped,
    read_text_capped,
    refuse,
    refusing_overflow,
    walk_nodes,
    relative_posix,
)
from agent_audit_kit.scanners._versions import Ver

PICKLE_RULE = "AAK-MODEL-PICKLE-001"
LOAD_RULE = "AAK-MODEL-LOAD-001"
REMOTE_CODE_RULE = "AAK-MODEL-REMOTE-CODE-001"

#: The file names the pickle rule reads, by suffix (compared in lower case).
MODEL_SUFFIXES = frozenset({".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"})
#: A model file larger than this is not read, and neither is a zip member that
#: decompresses to more.
MAX_MODEL_BYTES = 64 * 1024 * 1024
#: Opcodes walked per file, across every pickle in it.
MAX_PICKLE_OPCODES = 5_000_000
#: The largest zip central directory parsed: `zipfile` builds an object for
#: every entry it lists before a member can be read.
MAX_ZIP_DIRECTORY_BYTES = 4 * 1024 * 1024

_ZIP_MAGIC = b"PK\x03\x04"
_PICKLE_MEMBER_RE = re.compile(r"[^/]+/data\.pkl")

# ---------------------------------------------------------------------------
# The callables that run commands or code
# ---------------------------------------------------------------------------

_OS_EXEC = frozenset({
    "system", "popen", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp",
})
#: Modules of which only the names listed run commands or code.
_NAMED: dict[str, frozenset[str]] = {
    "os": _OS_EXEC,
    "posix": _OS_EXEC,
    "nt": _OS_EXEC,
    "builtins": frozenset({"eval", "exec", "compile", "__import__", "getattr"}),
    "importlib": frozenset({"import_module"}),
    "webbrowser": frozenset({"open", "open_new", "open_new_tab"}),
    "shutil": frozenset({"rmtree"}),
    "pty": frozenset({"spawn"}),
}
#: Modules, and their submodules, of which every name counts.
_ANY_NAME = frozenset({"subprocess", "runpy", "socket"})


def _resolved(module: str, name: str) -> tuple[str, str]:
    """The module and name the unpickler imports: Python 2 names map to their
    Python 3 homes (`__builtin__` to `builtins`, `commands` to `subprocess`)."""
    mapped = NAME_MAPPING.get((module, name))
    if mapped is not None:
        return mapped
    return IMPORT_MAPPING.get(module, module), name


def _runs_code(module: str, name: str) -> bool:
    names = _NAMED.get(module)
    if names is not None:
        return name in names
    return module.split(".", 1)[0] in _ANY_NAME


def _code_runner(module: str, name: str) -> str | None:
    """`module.name` as the unpickler resolves it, when it is on the list."""
    module, name = _resolved(module, name)
    return f"{module}.{name}" if _runs_code(module, name) else None


def _vocabulary() -> frozenset[str]:
    """Every string that can be the module or the name of a listed import."""
    words = set(_NAMED) | set(_ANY_NAME)
    for names in _NAMED.values():
        words |= names
    words |= {old for old, new in IMPORT_MAPPING.items() if new in _NAMED or new.split(".", 1)[0] in _ANY_NAME}
    for (old_module, old_name), (module, name) in NAME_MAPPING.items():
        if _runs_code(module, name):
            words |= {old_module, old_name}
    return frozenset(words)


_VOCABULARY = _vocabulary()
_ANY_NAME_PREFIXES = tuple(f"{module}." for module in sorted(_ANY_NAME))

# ---------------------------------------------------------------------------
# The opcode walk
# ---------------------------------------------------------------------------

_PAIR = -100  # GLOBAL and INST: two lines, module then name
_NEWLINE = pickletools.UP_TO_NEWLINE
_LENGTH_PREFIXED = {
    pickletools.TAKEN_FROM_ARGUMENT1: (1, "<B"),
    pickletools.TAKEN_FROM_ARGUMENT4: (4, "<i"),
    pickletools.TAKEN_FROM_ARGUMENT4U: (4, "<I"),
    pickletools.TAKEN_FROM_ARGUMENT8U: (8, "<Q"),
}


def _layout(op: pickletools.OpcodeInfo) -> int:
    if op.arg is None:
        return 0
    if op.arg is pickletools.stringnl_noescape_pair:
        return _PAIR
    return op.arg.n


#: Each opcode by its byte: its name and how its argument is laid out.
_OPCODES: dict[int, tuple[str, int]] = {ord(op.code): (op.name, _layout(op)) for op in pickletools.opcodes}

_UNICODE_OPS = frozenset({"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8"})
_BYTE_STRING_OPS = frozenset({"SHORT_BINSTRING", "BINSTRING"})
_PUT_OPS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_GET_OPS = frozenset({"GET", "BINGET", "LONG_BINGET"})
_STACK_UNCHANGED = frozenset({"PROTO", "FRAME"})

#: A memo index holds a value that is not a string, a string whose text is not
#: kept (it can name no listed import), or a string whose text is kept.
_NOT_STRING, _OTHER_STRING, _KEPT_STRING = 1, 2, 3
#: A string on the stack whose text the walk did not keep.
_UNKEPT = object()
#: A string longer than this names no module or callable on the list.
_LONGEST_NAME = 256


def _decoded(name: str, raw: bytes) -> object:
    """The value a string opcode pushes: its text, `_UNKEPT` for a string too
    long to name a listed import, or None when the unpickler could not decode it."""
    if len(raw) > _LONGEST_NAME + 2:
        return _UNKEPT
    try:
        if name in _UNICODE_OPS:
            return raw.decode("utf-8", "surrogatepass")
        if name == "UNICODE":
            return raw.decode("raw-unicode-escape")
        if name in _BYTE_STRING_OPS:
            return raw.decode("ascii")
        # STRING: a quoted Python 2 string literal.
        if len(raw) < 2 or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]:
            return None
        value = codecs.escape_decode(raw[1:-1])[0]
        # bytes in, bytes out; typeshed types the result as str under Python 3.9, so mypy needs the check.
        return value.decode("ascii") if isinstance(value, bytes) else value
    except (UnicodeDecodeError, ValueError):
        return None


def _memo_kind(value: object) -> int:
    if value is None:
        return _NOT_STRING
    if isinstance(value, str) and (value in _VOCABULARY or value.startswith(_ANY_NAME_PREFIXES)):
        return _KEPT_STRING
    return _OTHER_STRING


class _Pickles:
    """What walking one file's pickles found: the listed imports, by name, with
    the offset of the first; how many pickles were read to their end; and, when
    the walk gave up before the end, why."""

    def __init__(self) -> None:
        self.remaining = MAX_PICKLE_OPCODES
        self.imports: dict[str, int] = {}
        self.complete = 0
        self.gave_up = ""

    def walk(self, data: bytes) -> None:
        """Walk the pickles at the start of `data`, one after another, until a byte
        that is not an opcode, a pickle that does not end, or a reason to give up."""
        pos = 0
        while pos < len(data) and data[pos] in _OPCODES and not self.gave_up:
            pos = self._one(data, pos)
            if pos < 0:
                return
            self.complete += 1

    def _found(self, dotted: str, offset: int) -> None:
        self.imports.setdefault(dotted, offset)

    def _stack_global(self, module: object, name: object, offset: int) -> None:
        if module is None or name is None:
            self._found("an import whose module or name the pickle computes", offset)
        elif isinstance(module, str):
            if isinstance(name, str):
                dotted = _code_runner(module, name)
                if dotted is not None:
                    self._found(dotted, offset)
            else:  # a name the walk did not keep the text of
                resolved = IMPORT_MAPPING.get(module, module)
                if resolved.split(".", 1)[0] in _ANY_NAME:
                    self._found(f"{resolved}.<a name from the pickle's memo>", offset)

    def _one(self, data: bytes, pos: int) -> int:
        """Walk one pickle from `pos`; the offset after its STOP, or -1."""
        end = len(data)
        kinds = bytearray()          # memo index -> _NOT_STRING / _OTHER_STRING / _KEPT_STRING (0: unset)
        kept: dict[int, str] = {}    # memo index -> text, for _KEPT_STRING
        count = 0                    # len(memo): the index MEMOIZE writes
        stores = 0                   # memo writes so far
        below: object = None         # the second value on the stack
        top: object = None           # the value on top of the stack
        while True:
            if pos >= end:
                return -1
            entry = _OPCODES.get(data[pos])
            if entry is None:
                return -1
            if self.remaining <= 0:
                self.gave_up = f"a pickle past {MAX_PICKLE_OPCODES:,} opcodes"
                return -1
            self.remaining -= 1
            name, layout = entry
            offset = pos
            pos += 1
            # The argument: `raw` is its bytes, `pos` the next opcode.
            if layout >= 0:
                raw = data[pos:pos + layout]
                pos += layout
                if len(raw) < layout:
                    return -1
            elif layout == _NEWLINE:
                newline = data.find(b"\n", pos)
                if newline < 0:
                    return -1
                raw, pos = data[pos:newline], newline + 1
            elif layout == _PAIR:
                first = data.find(b"\n", pos)
                second = data.find(b"\n", first + 1) if first >= 0 else -1
                if second < 0:
                    return -1
                raw, line2, pos = data[pos:first], data[first + 1:second], second + 1
            else:
                width, fmt = _LENGTH_PREFIXED[layout]
                if pos + width > end:
                    return -1
                size = struct.unpack_from(fmt, data, pos)[0]
                pos += width
                if size < 0 or pos + size > end:
                    return -1
                raw = data[pos:pos + size]
                pos += size
            if name == "STOP":
                return pos
            if name in _STACK_UNCHANGED:
                continue
            if name == "MEMOIZE" or name in _PUT_OPS:
                if name == "MEMOIZE":
                    index = count
                elif name == "PUT":
                    if not raw.isdigit() or len(raw) > 12:
                        return -1
                    index = int(raw)
                else:
                    index = raw[0] if name == "BINPUT" else struct.unpack("<I", raw)[0]
                if index > stores:
                    self.gave_up = "a pickle that stores an object at a memo index no pickler writes"
                    return -1
                if index >= len(kinds):
                    kinds.extend(bytes(index + 1 - len(kinds)))
                if not kinds[index]:
                    count += 1
                kind = _memo_kind(top) if top is not _UNKEPT else _OTHER_STRING
                kinds[index] = kind
                if kind == _KEPT_STRING:
                    kept[index] = top  # type: ignore[assignment]
                else:
                    kept.pop(index, None)
                stores += 1
                continue
            value: object = None
            if name in _GET_OPS:
                if name == "GET":
                    index = int(raw) if raw.isdigit() and len(raw) <= 12 else -1
                else:
                    index = raw[0] if name == "BINGET" else struct.unpack("<I", raw)[0]
                kind = kinds[index] if 0 <= index < len(kinds) else 0
                value = kept[index] if kind == _KEPT_STRING else (_UNKEPT if kind == _OTHER_STRING else None)
            elif name in _UNICODE_OPS or name in _BYTE_STRING_OPS or name in ("UNICODE", "STRING"):
                value = _decoded(name, raw)
            elif name in ("GLOBAL", "INST"):
                try:
                    dotted = _code_runner(raw.decode("utf-8"), line2.decode("utf-8"))
                except UnicodeDecodeError:
                    dotted = None
                if dotted is not None:
                    self._found(dotted, offset)
            elif name == "STACK_GLOBAL":
                self._stack_global(below, top, offset)
            below, top = top, value


# ---------------------------------------------------------------------------
# Reading a model file
# ---------------------------------------------------------------------------


def _head(path: Path) -> bytes:
    """The first four bytes of a regular file, opened without waiting."""
    fd = os.open(path, _READ_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        return os.read(fd, 4)
    finally:
        os.close(fd)


def _directory_size(data: bytes) -> int | None:
    """The size of a zip's central directory, read where `zipfile` reads it:
    the end record in the last 22 bytes, else the last one within a comment's
    reach of the end, and the zip64 record just before it when there is one."""
    at = len(data) - 22
    if not (at >= 0 and data[at:at + 4] == b"PK\x05\x06" and data[-2:] == b"\x00\x00"):
        at = data.rfind(b"PK\x05\x06", max(len(data) - 22 - (1 << 16), 0))
        if at < 0 or at + 22 > len(data):
            return None
    size: int = struct.unpack_from("<I", data, at + 12)[0]
    locator = at - 20
    if locator >= 56 and data[locator:locator + 4] == b"PK\x06\x07":
        record = locator - 56
        if data[record:record + 4] == b"PK\x06\x06":
            size = struct.unpack_from("<Q", data, record + 40)[0]
    return size


def _zip_errors() -> tuple[type[BaseException], ...]:
    errors: list[type[BaseException]] = [
        zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, ValueError,
        zlib.error, struct.error,
    ]
    try:
        import lzma
    except ImportError:  # pragma: no cover - a Python built without lzma
        return tuple(errors)
    return (*errors, lzma.LZMAError)


_ZIP_ERRORS = _zip_errors()


def _walk_zip(data: bytes, pickles: _Pickles) -> list[str]:
    """Walk each `<folder>/data.pkl` of a zip; the members walked."""
    size = _directory_size(data)
    if size is None:
        pickles.gave_up = "a zip archive with no central directory zipfile can read"
        return []
    if size > MAX_ZIP_DIRECTORY_BYTES:
        pickles.gave_up = f"a zip archive whose central directory is over {MAX_ZIP_DIRECTORY_BYTES:,} bytes"
        return []
    walked: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if not _PICKLE_MEMBER_RE.fullmatch(info.filename):
                    continue
                if info.file_size > MAX_MODEL_BYTES:
                    pickles.gave_up = f"{info.filename} is over {MAX_MODEL_BYTES:,} bytes decompressed"
                    break
                with archive.open(info) as member:
                    raw = member.read(MAX_MODEL_BYTES + 1)
                if len(raw) > MAX_MODEL_BYTES:
                    pickles.gave_up = f"{info.filename} is over {MAX_MODEL_BYTES:,} bytes decompressed"
                    break
                walked.append(info.filename)
                pickles.walk(raw)
                if pickles.gave_up:
                    break
    except _ZIP_ERRORS as exc:
        pickles.gave_up = f"a zip archive zipfile could not read ({type(exc).__name__})"
    return walked


def _evidence(pickles: _Pickles, members: list[str]) -> str:
    shown = [f"{dotted} (at byte {offset})" for dotted, offset in list(pickles.imports.items())[:5]]
    more = len(pickles.imports) - len(shown)
    where = f"{', '.join(members)}: " if members else ""
    tail = f", and {more} more" if more > 0 else ""
    return (
        f"{where}the pickle imports {', '.join(shown)}{tail}; loading the file runs it. "
        "Read without unpickling."
    )


def _scan_model_file(path: Path, rel: str, scanned: set[str]) -> Finding | None:
    """AAK-MODEL-PICKLE-001 for one file, or None."""
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MODEL_BYTES:
            return None  # over the cap by its size: not read, as the rule states
        head = _head(path)
        if not head or not (head.startswith(_ZIP_MAGIC) or head[0] in _OPCODES):
            return None
        data = read_bytes_capped(path, MAX_MODEL_BYTES)
    except FileNotRead as exc:
        if exc.errno == errno.EFBIG:
            refuse(path, f"larger than {MAX_MODEL_BYTES:,} bytes when read, although its size said it was not")
        return None
    except OSError:
        return None
    pickles = _Pickles()
    members: list[str] = []
    if data.startswith(_ZIP_MAGIC):
        members = _walk_zip(data, pickles)
    else:
        pickles.walk(data)
    if pickles.imports:
        scanned.add(rel)
        return make_finding(PICKLE_RULE, rel, _evidence(pickles, members[:3]))
    if pickles.gave_up:
        refuse(path, f"{pickles.gave_up}; the imports past that point were not read")
    elif members or pickles.complete or data.startswith(b"\x80"):
        # A pickle read to its end, or one that names its protocol and then
        # stops where joblib writes an array's raw bytes.
        scanned.add(rel)
    return None


# ---------------------------------------------------------------------------
# Python code that loads models
# ---------------------------------------------------------------------------

#: Bytes a file must contain to be parsed at all.
_PY_MARKERS = ("trust_remote_code", "torch", "numpy", "joblib", "pandas")
_LOADERS = frozenset({"torch.load", "torch.serialization.load", "numpy.load", "joblib.load", "pandas.read_pickle"})
_LOADER_MODULES = frozenset({"torch", "numpy", "joblib", "pandas"})
_PATH_KEYWORDS = {
    "numpy.load": "file",
    "joblib.load": "filename",
    "pandas.read_pickle": "filepath_or_buffer",
}
_PATH_CALLS = frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath", "join"})
_TORCH_FIXED: Ver = (2, 6, 0)
_TORCH_PIN = DependencyPin(("torch",), _TORCH_FIXED, ecosystem="py", report_unversioned=True)
_TORCH_LOCKFILES = ("uv.lock", "poetry.lock", "Pipfile.lock")
_MODEL_ID_KEYWORDS = (
    "pretrained_model_name_or_path", "model_name_or_path", "model", "model_id", "repo_id", "path",
)
_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


class _PyFile(NamedTuple):
    aliases: dict[str, str]   # local name -> the dotted name it was imported as
    calls: list[ast.Call]
    dicts: list[ast.Dict]


def _walk_python(tree: ast.Module) -> _PyFile:
    aliases: dict[str, str] = {}
    calls: list[ast.Call] = []
    dicts: list[ast.Dict] = []
    for node in walk_nodes(tree):
        if isinstance(node, ast.Call):
            calls.append(node)
        elif isinstance(node, ast.Dict):
            dicts.append(node)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".", 1)[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return _PyFile(aliases, calls, dicts)


def _dotted(func: ast.expr, aliases: dict[str, str]) -> str | None:
    """The dotted name a call's function resolves to through the file's imports."""
    attrs: list[str] = []
    node = func
    while isinstance(node, ast.Attribute):
        attrs.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    base = aliases.get(node.id)
    if base is None:
        return None
    return ".".join([base, *reversed(attrs)])


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return "a call"


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _argument(call: ast.Call, index: int, name: str) -> ast.expr | None:
    found = _keyword(call, name)
    if found is None and len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        found = call.args[index]
    return found


def _passes_kwargs(call: ast.Call) -> bool:
    return any(keyword.arg is None for keyword in call.keywords)


def _is_constant(node: ast.expr | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _fixed_path(node: ast.expr) -> bool:
    """A path written only with string literals: a literal, an f-string with no
    fields, `Path(...)` or `os.path.join(...)` of literals, or `/` and `+` of them."""
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.Constant):
            if not isinstance(item.value, (str, bytes)):
                return False
        elif isinstance(item, ast.JoinedStr):
            if not all(isinstance(part, ast.Constant) for part in item.values):
                return False
        elif isinstance(item, ast.BinOp) and isinstance(item.op, (ast.Div, ast.Add)):
            stack.extend((item.left, item.right))
        elif isinstance(item, ast.Call) and _callee(item.func) in _PATH_CALLS:
            if item.keywords or not item.args or any(isinstance(a, ast.Starred) for a in item.args):
                return False
            stack.extend(item.args)
        else:
            return False
    return True


def _shown(node: ast.expr) -> str:
    """A short name for a path argument, for evidence."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return "an expression"


class _TorchVersions:
    """Whether each directory's torch is 2.6 or later, from the nearest directory
    at or above it, up to the project root, that says anything about torch."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.seen: dict[Path, tuple[bool, str]] = {}

    def _here(self, directory: Path) -> tuple[bool, str] | None:
        for name in _TORCH_LOCKFILES:
            lockfile = read_lockfile(directory / name)
            versions = lockfile.index.get("torch") if lockfile is not None else None
            if versions:
                low = min(versions)
                where = relative_posix(directory / name, self.root)
                return low >= _TORCH_FIXED, f"{where} resolves torch {'.'.join(map(str, low))}"
        for path in [*sorted(directory.glob("requirements*.txt")), directory / "pyproject.toml"]:
            manifest = read_manifest(path) if path.is_file() else None
            if manifest is None:
                continue
            names = (re.sub(r"[-_.]+", "-", d.name).lower() for d in manifest.naming(_TORCH_PIN.as_table_pin()))
            if "torch" not in names:
                continue
            where = relative_posix(path, self.root)
            hit = pinned_dependency(manifest, _TORCH_PIN)
            if hit is None:
                return True, f"{where} requires torch 2.6 or later"
            return False, f"{where} declares torch as {hit.quoted}"
        return None

    def verdict(self, file: Path) -> tuple[bool, str]:
        walked: list[Path] = []
        directory = file.parent
        found: tuple[bool, str] | None = None
        while True:
            if directory in self.seen:
                found = self.seen[directory]
                break
            walked.append(directory)
            found = self._here(directory)
            if found is not None or directory == self.root or directory.parent == directory:
                break
            directory = directory.parent
        if found is None:
            found = (False, "the project declares no torch version AAK reads")
        for each in walked:
            self.seen[each] = found
        return found


def _torch_load(call: ast.Call, path: Path, rel: str, torch: _TorchVersions) -> Finding | None:
    if _passes_kwargs(call):
        return None
    weights_only = _keyword(call, "weights_only")
    if _is_constant(weights_only, False):
        why = "weights_only=False, so it unpickles whatever the file imports"
    elif weights_only is not None and not _is_constant(weights_only, None):
        return None  # True, or a value set elsewhere
    else:
        pickle_module = _argument(call, 2, "pickle_module")
        if pickle_module is not None and not _is_constant(pickle_module, None):
            why = "a pickle_module and no weights_only, which turns weights_only off on every torch release"
        else:
            safe, how = torch.verdict(path)
            if safe:
                return None
            why = (f"no weights_only, and {how}: torch below 2.6 unpickles whatever the file imports "
                   "unless weights_only=True")
    return make_finding(LOAD_RULE, rel, f"torch.load() with {why}", call.lineno)


def _pickle_load(call: ast.Call, loader: str, rel: str) -> Finding | None:
    if loader == "numpy.load" and not _is_constant(_argument(call, 2, "allow_pickle"), True):
        return None
    target = _argument(call, 0, _PATH_KEYWORDS[loader])
    if target is None or _fixed_path(target):
        return None
    how = "with allow_pickle=True " if loader == "numpy.load" else ""
    return make_finding(
        LOAD_RULE, rel,
        f"{loader}() {how}unpickles {_shown(target)}, a path the code does not fix; whoever "
        "controls that file runs code here",
        call.lineno,
    )


def _model_id(call: ast.Call) -> str | None:
    for name in _MODEL_ID_KEYWORDS:
        value = _keyword(call, name)
        if value is not None:
            break
    else:
        index = 1 if _callee(call.func) == "pipeline" else 0
        value = call.args[index] if len(call.args) > index else None
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value[:200]
    return None


def _revision_note(revision: ast.expr | None) -> str:
    if isinstance(revision, ast.Constant) and isinstance(revision.value, str) and _COMMIT_RE.fullmatch(revision.value):
        return f"revision pins commit {revision.value[:12]}, so the code is the one reviewed at that commit"
    return "no revision pins a commit, so the next push to the repository changes the code that runs"


def _remote_code(file: _PyFile, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for call in file.calls:
        if not _is_constant(_keyword(call, "trust_remote_code"), True):
            continue
        model = _model_id(call)
        source = f" from {model!r}" if model else ""
        findings.append(make_finding(
            REMOTE_CODE_RULE, rel,
            f"{_callee(call.func)}() sets trust_remote_code=True, so Python files the repository "
            f"ships run on load{source}; {_revision_note(_keyword(call, 'revision'))}",
            call.lineno,
        ))
    for mapping in file.dicts:
        entries = {
            key.value: value for key, value in zip(mapping.keys, mapping.values)
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
        if _is_constant(entries.get("trust_remote_code"), True):
            findings.append(make_finding(
                REMOTE_CODE_RULE, rel,
                "a mapping sets trust_remote_code to True for the loader it is passed to, so Python "
                f"files the repository ships run on load; {_revision_note(entries.get('revision'))}",
                mapping.lineno,
            ))
    return findings


def _scan_python(text: str, path: Path, rel: str, torch: _TorchVersions) -> list[Finding] | None:
    """The file's findings, or None when it loads no model the rules read."""
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    file = _walk_python(tree)
    findings = _remote_code(file, rel) if "trust_remote_code" in text else []
    if not any(module.split(".", 1)[0] in _LOADER_MODULES for module in file.aliases.values()):
        return findings or None
    for call in file.calls:
        loader = _dotted(call.func, file.aliases)
        if loader not in _LOADERS:
            continue
        if loader.startswith("torch."):
            found = _torch_load(call, path, rel, torch)
        else:
            found = _pickle_load(call, loader, rel)
        if found is not None:
            findings.append(found)
    return findings


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------


def _files(project_root: Path) -> tuple[list[Path], list[Path]]:
    """The Python files and the model files below the root, in walk order."""
    python: list[Path] = []
    models: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            suffix = os.path.splitext(filename)[1].lower()
            if suffix == ".py":
                python.append(Path(dirpath, filename))
            elif suffix in MODEL_SUFFIXES:
                models.append(Path(dirpath, filename))
    return python, models


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan model files and the Python code that loads models.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    python, models = _files(project_root)
    for path in models:
        found = _scan_model_file(path, relative_posix(path, project_root), scanned)
        if found is not None:
            findings.append(found)
    torch = _TorchVersions(project_root)
    for path in python:
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
        except OSError:
            continue
        if not any(marker in text for marker in _PY_MARKERS):
            continue
        rel = relative_posix(path, project_root)
        with refusing_overflow(path):
            file_findings = _scan_python(text, path, rel, torch)
            if file_findings is not None:
                scanned.add(rel)
                findings.extend(sorted(file_findings, key=lambda f: (f.line_number or 0, f.rule_id)))
    return findings, scanned
