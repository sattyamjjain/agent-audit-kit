"""Smoke-test one standalone binary archive the way a user runs it.

    python packaging/pyinstaller/smoke.py binaries/agent-audit-kit_0.7.0_linux_amd64.tar.gz

It unpacks the archive into a new temporary directory and runs the binary with
an environment of its own: PATH holds one empty directory (so no `python` can be
found, and the check says so), the home, cache and AAK_HOME directories are
empty (so the scan reads the feeds bundled in the binary, never a cache), and
every proxy variable points at a closed port. The release workflow runs it inside
a network namespace on Linux and a no-network sandbox on macOS, so the scans
below also prove the binary works offline there.

The checks: `--version` from both names (the cold run timed, and the warm runs
held to VERSION_BUDGET_S); `scanners --json` counts SCANNER_COUNT; a
`--strict-loading` scan of the MCP fixture the image's smoke test uses finds
AAK-MCP-015, reads only bundled feeds, and exits 0, 1 and 1 under `--fail-on`
none, critical and the default; the taint extra's data flow on a TypeScript
fixture the pattern fallback reports nothing on; `verify-bundle --offline`
accepting the committed v0.6.9 release signature and refusing it for another
tag; and a PDF from `report`. A target built without an extra
(packaging/assets.py) is checked for the refusal or fallback instead.

Writes a Markdown table to stdout and to --summary (default $GITHUB_STEP_SUMMARY),
and exits 1 when any check fails. Standard library only, and it imports nothing
from agent_audit_kit: it reads the checkout's expectations as text.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, NamedTuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
#: The scan the image's smoke test runs (build-and-attest.yml), and its rule.
MCP_FIXTURE = REPO / "tests" / "fixtures" / "cves" / "cve-2026-94044-mcp-route" / "vulnerable"
#: A Genkit tool handler: the data-flow engine reports AAK-TAINT-001 to -005 on it,
#: the pattern fallback nothing (tests/test_taint_ts.py FALLBACK).
TAINT_FIXTURE = REPO / "tests" / "fixtures" / "taint" / "ts" / "genkit" / "vulnerable"
SIGNED = REPO / "tests" / "fixtures" / "sigstore" / "v0.6.9" / "sbom.cdx.json"
TAINT_RULES = {f"AAK-TAINT-00{n}" for n in range(1, 6)}
#: `aak --version`, warm, on a release runner. A cold first run is recorded, not
#: held: on a fresh runner it includes the antivirus or page-cache cost of a
#: directory unpacked a second earlier, which says nothing about the binary.
VERSION_BUDGET_S = 1.5
DEAD_PROXY = "http://127.0.0.1:9"


class Result(NamedTuple):
    check: str
    ok: bool
    detail: str


def _assets() -> ModuleType:
    spec = importlib.util.spec_from_file_location("aak_assets", REPO / "packaging" / "assets.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _checkout_constant(name: str) -> str:
    text = (REPO / "agent_audit_kit" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(rf"^{name}\s*=\s*(\S+)", text, re.M)
    if not match:
        raise SystemExit(f"agent_audit_kit/__init__.py sets no {name}")
    return match.group(1).strip("\"'")


def unpack(archive: Path, into: Path) -> Path:
    """Unpack into `into` and return the archive's one top directory."""
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
            zf.extractall(into)
    else:
        with tarfile.open(archive) as tf:
            names = tf.getnames()
            if hasattr(tarfile, "data_filter"):
                tf.extractall(into, filter="data")
            else:  # pragma: no cover - Python without PEP 706
                tf.extractall(into)
    tops = {name.split("/", 1)[0] for name in names}
    if len(tops) != 1:
        raise SystemExit(f"{archive.name} has {len(tops)} top-level entries, not one: {sorted(tops)[:5]}")
    return into / tops.pop()


def isolated_env(home: Path, empty_path: Path) -> dict[str, str]:
    """A child environment with no Python on PATH, empty user directories, and
    proxies that lead nowhere."""
    env = {"PATH": str(empty_path)}
    for keep in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR"):
        if keep in os.environ:
            env[keep] = os.environ[keep]
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME",
                 "XDG_CACHE_HOME", "XDG_DATA_HOME", "AAK_HOME"):
        (home / name).mkdir(parents=True, exist_ok=True)
        env[name] = str(home / name)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[name] = DEAD_PROXY
    env["NO_PROXY"] = env["no_proxy"] = ""
    return env


class Smoke:
    def __init__(self, top: Path, target: Any, env: dict[str, str], work: Path) -> None:
        self.top, self.target, self.env, self.work = top, target, env, work
        self.results: list[Result] = []

    def run(self, *args: str, name: str = "aak") -> tuple[int, str, float]:
        exe = self.top / (name + (".exe" if self.target.os == "windows" else ""))
        start = time.perf_counter()
        proc = subprocess.run(
            [str(exe), *args], env=self.env, cwd=str(self.work), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=300,
        )
        return proc.returncode, proc.stdout + proc.stderr, time.perf_counter() - start

    def check(self, label: str, fn: Callable[[], str]) -> None:
        try:
            self.results.append(Result(label, True, fn()))
        except Exception as exc:  # noqa: BLE001 - every failure is reported, then the run fails
            self.results.append(Result(label, False, f"{type(exc).__name__}: {exc}"))

    def scan_json(self, path: Path, out_name: str, *extra: str) -> tuple[int, dict[str, Any]]:
        out = self.work / out_name
        code, text, _ = self.run("scan", str(path), "--strict-loading", "--format", "json", "-o", str(out), *extra)
        if not out.is_file():
            raise AssertionError(f"scan exited {code} and wrote no report: {text[-400:]}")
        return code, json.loads(out.read_text(encoding="utf-8"))


def _layout(top: Path, target: Any) -> str:
    main, second = (top / name for name in target.executables)
    assert main.is_file(), f"{main.name} is missing"
    assert (top / "_internal").is_dir(), "_internal/ is missing"
    assert (top / "LICENSE").is_file() and (top / "NOTICE").is_file() and (top / "licenses" / "INDEX.txt").is_file(), "licence files are missing"
    if target.os == "windows":
        assert second.is_file(), f"{second.name} is missing"
        return f"{main.name} and a copy, {second.name}"
    assert second.is_symlink() and os.readlink(second) == main.name, f"{second.name} is not a link to {main.name}"
    return f"{main.name}, and {second.name} linking to it"


def run_checks(smoke: Smoke, version: str, scanner_count: int) -> dict[str, float]:
    target, timings = smoke.target, {}

    def no_python() -> str:
        found = [n for n in ("python", "python3", "py") if shutil.which(n, path=smoke.env["PATH"])]
        assert not found, f"the child PATH finds {found}"
        return f"PATH={smoke.env['PATH']} holds no interpreter"

    def versions() -> str:
        code, text, cold = smoke.run("--version")
        assert code == 0 and f"version {version}" in text, f"exit {code}: {text.strip()[:200]}"
        warm = [smoke.run("--version")[2] for _ in range(5)]
        timings["cold"], timings["warm"] = cold, statistics.median(warm)
        code, text, _ = smoke.run("--version", name="agent-audit-kit")
        assert code == 0 and f"version {version}" in text, f"agent-audit-kit: exit {code}: {text.strip()[:200]}"
        assert timings["warm"] <= VERSION_BUDGET_S, f"warm --version took {timings['warm']:.2f} s"
        return f"{version}; cold {cold:.2f} s, warm median {timings['warm']:.2f} s"

    def scanners() -> str:
        code, text, _ = smoke.run("scanners", "--json")
        count = json.loads(text)["count"] if code == 0 else None
        assert count == scanner_count, f"exit {code}, count {count}, the checkout's SCANNER_COUNT {scanner_count}"
        return f"{count} scanners"

    def mcp_scan() -> str:
        code, report = smoke.scan_json(MCP_FIXTURE, "mcp.json", "--fail-on", "none")
        rules = {f["ruleId"] for f in report["findings"]}
        assert code == 0 and "AAK-MCP-015" in rules, f"exit {code}, rules {sorted(rules)}"
        origins = {name: feed.get("origin") for name, feed in report.get("dataFeeds", {}).items()}
        assert origins and set(origins.values()) == {"bundled"}, f"feeds read: {origins}"
        return f"{len(report['findings'])} findings incl. AAK-MCP-015; feeds {sorted(origins)} bundled"

    def exit_codes() -> str:
        codes = {}
        for label, extra in (("critical", ("--fail-on", "critical")), ("default", ())):
            codes[label] = smoke.scan_json(MCP_FIXTURE, f"mcp-{label}.json", *extra)[0]
        code, text, _ = smoke.run("verify-bundle", str(SIGNED), "--signature", str(SIGNED) + ".missing")
        codes["usage error"] = code
        assert codes == {"critical": 1, "default": 1, "usage error": 2}, codes
        return ", ".join(f"{k} {v}" for k, v in codes.items())

    def taint() -> str:
        _, report = smoke.scan_json(TAINT_FIXTURE, "taint.json", "--fail-on", "none")
        rules = {f["ruleId"] for f in report["findings"]}
        analysis = report.get("analysis", {})
        if "taint" in target.extras:
            assert TAINT_RULES <= rules, f"data flow found {sorted(rules)}"
            fallback = {lang: row for lang, row in analysis.items() if row.get("status") != "data-flow" or not row.get("grammar")}
            assert analysis and not fallback, f"languages not on data flow: {fallback}"
            return f"{len(TAINT_RULES)} AAK-TAINT rules by data flow; {len(analysis)} grammars loaded"
        assert analysis.get("typescript", {}).get("status") == "pattern-fallback", analysis
        return "built without taint: the pattern fallback ran"

    def verify() -> str:
        sig = str(SIGNED) + ".sigstore.json"
        code, text, _ = smoke.run("verify-bundle", str(SIGNED), "--signature", sig, "--tag", "v0.6.9", "--offline")
        if "verify" not in target.extras:
            assert code == 2 and "built without signature verification" in text, f"exit {code}: {text.strip()[:300]}"
            return "built without verify: refuses with the binary's own message"
        assert code == 0 and "release.yml@refs/tags/v0.6.9" in text, f"exit {code}: {text.strip()[:300]}"
        code, text, _ = smoke.run("verify-bundle", str(SIGNED), "--signature", sig, "--tag", "v0.6.8", "--offline")
        assert code == 2, f"another tag: exit {code}: {text.strip()[:300]}"
        return "v0.6.9 signature verifies offline; refused for v0.6.8"

    def pdf() -> str:
        out = smoke.work / "report.pdf"
        code, text, _ = smoke.run("report", str(MCP_FIXTURE), "--framework", "soc2", "--format", "pdf", "-o", str(out))
        assert code == 0 and out.is_file() and out.read_bytes()[:5] == b"%PDF-", f"exit {code}: {text.strip()[:300]}"
        return f"{out.stat().st_size} bytes"

    smoke.check("No Python on PATH", no_python)
    smoke.check("--version, both names", versions)
    smoke.check("scanners --json", scanners)
    smoke.check("scan --strict-loading, bundled feeds", mcp_scan)
    smoke.check("exit codes", exit_codes)
    smoke.check("taint extra", taint)
    smoke.check("verify extra", verify)
    smoke.check("pdf extra", pdf)
    return timings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--summary", type=Path, default=os.environ.get("GITHUB_STEP_SUMMARY") or None)
    parser.add_argument("--keep", type=Path, help="unpack here and keep it, instead of a temporary directory")
    args = parser.parse_args(argv)

    assets = _assets()
    match = assets.ASSET_NAME.match(args.archive.name)
    if not match:
        raise SystemExit(f"{args.archive.name} is not a release asset name")
    target = assets.BY_KEY[f"{match['os']}_{match['arch']}"]
    if target != assets.host_target():
        raise SystemExit(f"{args.archive.name} is for {target.key}; this machine runs {assets.host_target().key}")
    version = _checkout_constant("__version__")
    scanner_count = int(_checkout_constant("SCANNER_COUNT"))

    base = (args.keep or Path(tempfile.mkdtemp(prefix="aak-smoke-"))).resolve()
    base.mkdir(parents=True, exist_ok=True)
    top = unpack(args.archive, base / "unpacked")
    work = base / "work"
    work.mkdir(exist_ok=True)
    empty_path = base / "empty-path"
    empty_path.mkdir(exist_ok=True)
    env = isolated_env(base / "home", empty_path)

    smoke = Smoke(top, target, env, work)
    smoke.check("archive layout", lambda: _layout(top, target))
    timings = run_checks(smoke, version, scanner_count)

    unpacked = sum(p.lstat().st_size for p in top.rglob("*") if p.is_file() or p.is_symlink())
    lines = [
        f"### {args.archive.name}",
        "",
        f"{args.archive.stat().st_size / 1e6:.1f} MB archived, {unpacked / 1e6:.1f} MB unpacked; "
        f"extras: {', '.join(target.extras)}{'; ' + target.note if target.note else ''}.",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    lines += [f"| {r.check} | {'pass' if r.ok else 'FAIL'} | {r.detail.replace('|', '/')} |" for r in smoke.results]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as handle:
            handle.write(report + "\n")
    if timings.get("cold", 0) > VERSION_BUDGET_S:
        print(f"::warning::cold --version took {timings['cold']:.2f} s (warm {timings.get('warm', 0):.2f} s)")
    return 0 if all(r.ok for r in smoke.results) else 1


if __name__ == "__main__":
    sys.exit(main())
