# PyInstaller spec for the standalone binaries: one directory, `aak` and its
# `_internal/` beside it. One-dir, not one-file: a one-file binary unpacks the
# whole bundle to a temporary directory on every run, and the config-gate hooks
# need sub-second starts.
#
# packaging/pyinstaller/build.py runs it inside a virtualenv that holds
# requirements.txt and the release's wheel, with AAK_BINARY_EXTRAS naming the
# extras the target ships (packaging/assets.py TARGETS). An extra the target
# ships but the environment lacks stops the build, rather than shipping a binary
# that falls back without saying so.
import os
from importlib.util import find_spec

from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
    copy_metadata,
)

#: The importable packages each extra brings, as pyproject.toml declares them.
EXTRA_PACKAGES = {
    "taint": (
        "tree_sitter",
        "tree_sitter_typescript",
        "tree_sitter_java",
        "tree_sitter_kotlin",
        "tree_sitter_c_sharp",
        "tree_sitter_go",
        "tree_sitter_rust",
        "tree_sitter_ruby",
        "tree_sitter_php",
    ),
    "verify": ("sigstore", "sigstore_models", "rekor_types", "tuf", "rfc3161_client", "securesystemslib"),
    "pdf": ("reportlab",),
}

extras = [name for name in os.environ.get("AAK_BINARY_EXTRAS", ",".join(EXTRA_PACKAGES)).split(",") if name]
unknown = sorted(set(extras) - set(EXTRA_PACKAGES))
if unknown:
    raise SystemExit(f"AAK_BINARY_EXTRAS names no extra: {unknown}")
missing = [pkg for extra in extras for pkg in EXTRA_PACKAGES[extra] if find_spec(pkg) is None]
if missing:
    raise SystemExit(f"the target ships {extras}, but these are not installed: {missing}")

# The engine imports its scanners by name (engine._OPTIONAL_SCANNERS), which no
# static analysis follows, so every module of the package is named here. The
# data files are the bundled feeds and rule data (data/), the presets, and the
# skills and agents `aak integrate` installs, which the wheel carries; the
# nested CLAUDE.md files are contributor notes, which the wheel leaves out too.
hiddenimports = collect_submodules("agent_audit_kit")
datas = collect_data_files("agent_audit_kit", excludes=["**/CLAUDE.md"])
datas += copy_metadata("agent-audit-kit")
binaries = []

for extra in extras:
    for pkg in EXTRA_PACKAGES[extra]:
        hiddenimports += collect_submodules(pkg) if extra == "taint" else []
        datas += collect_data_files(pkg)
        binaries += collect_dynamic_libs(pkg)
        if extra == "taint":
            # The scan report names each grammar's version, read from its
            # distribution metadata (scanners/_taint grammar_version).
            datas += copy_metadata(pkg.replace("_", "-"))

a = Analysis(
    [os.path.join(SPECPATH, "aak_entry.py")],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "_tkinter"],
    noarchive=False,
    # Click builds every --help from docstrings, which -OO would strip.
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="aak",
    console=True,
    # UPX-packed executables are a common antivirus false positive, and strip
    # breaks the macOS signature PyInstaller applies.
    upx=False,
    strip=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="aak", upx=False, strip=False)
