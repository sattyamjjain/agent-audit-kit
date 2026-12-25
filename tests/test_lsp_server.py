"""The language server (`aak inspect-ide --serve`), driven over pipes with no editor.

`_Client` speaks the protocol's framing to a server in a subprocess (the command an
editor starts) or on a thread (to steer its timing). The server checks each buffer
through `aak check-file`'s path, so the parity test holds its diagnostics to the
command's JSON report on fixture files of every format it reads.
"""

from __future__ import annotations

import io
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import __version__
from agent_audit_kit.cli import cli
from agent_audit_kit.ide import framing, lsp_diag
from agent_audit_kit.ide.lsp_diag import LanguageServer, check_buffer, path_to_uri, serve_stdio, uri_to_path
from agent_audit_kit.models import Finding
from agent_audit_kit.rules.links import help_uri

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
WAIT = 90.0

CLEAN_MCP = '{\n  "mcpServers": {}\n}\n'
#: A remote server over cleartext http: AAK-TRANSPORT-001, CRITICAL from the buffer alone. (A bare
#: https remote is AAK-MCP-001 at INFO, below the default floor, so it shows no diagnostic.)
REMOTE_CLEARTEXT = json.dumps({"mcpServers": {"remote": {"type": "http", "url": "http://mcp.example.invalid/mcp"}}},
                              indent=2) + "\n"
CLEARTEXT_RULE = "AAK-TRANSPORT-001"
NOAUTH_RULE = "AAK-MCP-001"


def _frame(obj: Any) -> bytes:
    body = json.dumps(obj).encode("utf-8")
    return b"Content-Length: %d\r\n\r\n" % len(body) + body


class _Client:
    """A language client over two byte streams."""

    def __init__(self, to_server: IO[bytes], from_server: IO[bytes]) -> None:
        self._to = to_server
        self.inbox: queue.Queue[dict[str, Any]] = queue.Queue()
        self.seen: list[dict[str, Any]] = []
        self._next_id = 0
        threading.Thread(target=self._read, args=(from_server,), daemon=True).start()

    def _read(self, stream: IO[bytes]) -> None:
        while True:
            frame = framing.read_frame(stream)
            if frame.eof:
                return
            assert frame.body is not None, frame.refused
            self.inbox.put(json.loads(frame.body))

    def raw(self, data: bytes) -> None:
        self._to.write(data)
        self._to.flush()

    def send(self, obj: dict[str, Any]) -> None:
        self.raw(_frame({"jsonrpc": "2.0", **obj}))

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self.send({"method": method, "params": params})

    def next(self, match: Callable[[dict[str, Any]], bool], timeout: float = WAIT) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"no matching message in {timeout} s; got {self.seen[-5:]}")
            try:
                msg = self.inbox.get(timeout=left)
            except queue.Empty:
                continue
            self.seen.append(msg)
            if match(msg):
                return msg

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        rid = self._next_id
        self.send({"id": rid, "method": method, "params": params or {}})
        return self.next(lambda m: m.get("id") == rid and "method" not in m)

    def initialize(self, root: Path) -> dict[str, Any]:
        reply = self.request("initialize", {"processId": None, "rootUri": path_to_uri(root), "capabilities": {}})
        self.notify("initialized", {})
        return reply

    def open(self, path: Path, text: str, version: int = 1) -> None:
        self.notify("textDocument/didOpen", {"textDocument": {
            "uri": path_to_uri(path), "languageId": "json", "version": version, "text": text}})

    def change(self, path: Path, text: str, version: int) -> None:
        self.notify("textDocument/didChange", {
            "textDocument": {"uri": path_to_uri(path), "version": version}, "contentChanges": [{"text": text}]})

    def diagnostics(self, path: Path, timeout: float = WAIT) -> dict[str, Any]:
        uri = path_to_uri(path)
        msg = self.next(lambda m: m.get("method") == "textDocument/publishDiagnostics"
                        and m["params"]["uri"] == uri, timeout)
        return msg["params"]

    def quiet(self, seconds: float) -> list[dict[str, Any]]:
        """Every message that arrives within `seconds`."""
        out = []
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            try:
                out.append(self.inbox.get(timeout=left))
            except queue.Empty:
                break
        self.seen += out
        return out


@pytest.fixture
def server(tmp_path: Path) -> Any:
    """`aak inspect-ide --serve` in a subprocess, as an editor starts it."""
    procs: list[subprocess.Popen[bytes]] = []

    def start(root: Path) -> tuple[_Client, subprocess.Popen[bytes]]:
        env = {**os.environ, "PYTHONPATH": str(REPO)}
        log = open(tmp_path / f"stderr-{len(procs)}.log", "wb")  # noqa: SIM115 — closed with the process
        proc = subprocess.Popen(
            [sys.executable, "-m", "agent_audit_kit.cli", "inspect-ide", "--serve", str(root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, env=env,
        )
        procs.append(proc)
        assert proc.stdin is not None and proc.stdout is not None
        return _Client(proc.stdin, proc.stdout), proc

    yield start
    for proc in procs:
        if proc.poll() is None:
            proc.kill()
        proc.wait(10)


def _stop(client: _Client, proc: subprocess.Popen[bytes]) -> int:
    assert client.request("shutdown")["result"] is None
    client.notify("exit", {})
    return proc.wait(30)


def _project(tmp_path: Path, name: str = "project") -> Path:
    root = tmp_path / name
    (root / ".git").mkdir(parents=True)
    return root


# ---- The session -------------------------------------------------------------------------


def test_a_buffer_is_checked_as_typed_and_cleared_when_fixed_or_closed(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path, "my project")  # a space: the URIs carry %20
    mcp = root / ".mcp.json"
    mcp.write_text(CLEAN_MCP, encoding="utf-8")  # the file on disk is clean
    client, proc = server(root)

    reply = client.initialize(root)
    assert "%20" in path_to_uri(root)
    assert reply["result"]["serverInfo"] == {"name": "agent-audit-kit", "version": __version__}
    assert reply["result"]["capabilities"]["textDocumentSync"] == {
        "openClose": True, "change": 1, "save": {"includeText": False},
    }
    assert "diagnosticProvider" not in reply["result"]["capabilities"]

    client.open(mcp, REMOTE_CLEARTEXT)  # the unsaved buffer adds a remote server over cleartext http
    published = client.diagnostics(mcp)
    assert published["uri"] == path_to_uri(mcp) and published["version"] == 1
    (diag,) = [d for d in published["diagnostics"] if d["code"] == CLEARTEXT_RULE]
    line = diag["range"]["start"]["line"]
    assert diag["range"]["end"] == {"line": line, "character": len(REMOTE_CLEARTEXT.splitlines()[line])}
    assert diag["range"]["start"]["character"] == 0
    assert diag["source"] == "AgentAuditKit" and diag["severity"] == 1
    assert diag["codeDescription"] == {"href": help_uri(CLEARTEXT_RULE)}
    assert diag["message"].startswith(f"[{CLEARTEXT_RULE}] CRITICAL: ") and diag["data"] == {"severity": "critical"}

    client.change(mcp, CLEAN_MCP, 2)
    assert client.diagnostics(mcp) == {"uri": path_to_uri(mcp), "diagnostics": [], "version": 2}

    client.change(mcp, REMOTE_CLEARTEXT, 3)
    assert client.diagnostics(mcp)["diagnostics"]
    client.notify("textDocument/didClose", {"textDocument": {"uri": path_to_uri(mcp)}})
    assert client.diagnostics(mcp)["diagnostics"] == []
    assert _stop(client, proc) == 0


def test_edits_that_arrive_together_are_checked_once_at_the_newest_text(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path)
    mcp = root / ".mcp.json"
    client, proc = server(root)
    client.initialize(root)
    client.open(mcp, CLEAN_MCP)
    assert client.diagnostics(mcp)["diagnostics"] == []
    for version in range(2, 7):
        client.change(mcp, REMOTE_CLEARTEXT if version % 2 == 0 else CLEAN_MCP, version)
    published = client.diagnostics(mcp)
    assert published["version"] == 6 and published["diagnostics"]
    later = client.quiet(1.5)
    assert [m for m in later if m.get("method") == "textDocument/publishDiagnostics"] == []
    assert _stop(client, proc) == 0


def test_a_settings_file_in_a_nested_project_is_judged_at_that_project(server: Any, tmp_path: Path) -> None:
    """The root is found from the file (the directory above `.claude/`), not taken
    from the file's parent, which made `.claude/` the root and the file an unknown
    `settings.json`."""
    workspace = tmp_path / "workspace"
    nested = workspace / "services" / "agent"
    shutil.copytree(FIXTURES / "agent_gates" / "missing" / "node", nested)
    settings = nested / ".claude" / "settings.json"
    client, proc = server(workspace)
    client.initialize(workspace)
    client.open(settings, settings.read_text(encoding="utf-8"))
    codes = {d["code"] for d in client.diagnostics(settings)["diagnostics"]}
    assert "AAK-HOOK-004" in codes
    assert _stop(client, proc) == 0


def test_a_file_aak_does_not_read_gets_no_diagnostics(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path)
    notes = root / "notes.txt"
    client, proc = server(root)
    client.initialize(root)
    client.open(notes, "https://example.com/mcp no auth\n")
    assert client.diagnostics(notes)["diagnostics"] == []
    assert _stop(client, proc) == 0


def test_a_file_of_kind_other_is_answered_before_the_engine_loads(tmp_path: Path) -> None:
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from agent_audit_kit.ide.lsp_diag import check_buffer\n"
        f"assert check_buffer(Path({str(tmp_path / 'notes.txt')!r}), b'x') == []\n"
        "print('agent_audit_kit.engine' in sys.modules, 'agent_audit_kit.scanners.mcp_config' in sys.modules)\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={**os.environ, "PYTHONPATH": str(REPO)})
    assert out.stdout.split() == ["False", "False"]


def test_an_over_cap_message_is_skipped_and_the_server_goes_on(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path)
    client, proc = server(root)
    client.initialize(root)
    size = framing.MAX_CONTENT_LENGTH + 1
    client.raw(b"Content-Length: %d\r\n\r\n" % size + b"x" * size)
    logged = client.next(lambda m: m.get("method") == "window/logMessage")
    assert "larger than 8,388,608 bytes" in logged["params"]["message"]
    reply = client.request("aak/unknown")
    assert reply["error"]["code"] == -32601
    mcp = root / ".mcp.json"
    client.open(mcp, REMOTE_CLEARTEXT)
    assert client.diagnostics(mcp)["diagnostics"]
    assert _stop(client, proc) == 0


def test_a_buffer_over_the_check_cap_gets_one_warning_and_no_diagnostics(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path)
    mcp = root / ".mcp.json"
    client, proc = server(root)
    client.initialize(root)
    big = REMOTE_CLEARTEXT + " " * 2_000_000
    client.open(mcp, big)
    shown = client.next(lambda m: m.get("method") == "window/showMessage")
    assert "larger than 2,000,000 bytes" in shown["params"]["message"]
    assert client.diagnostics(mcp)["diagnostics"] == []
    assert _stop(client, proc) == 0


def test_saving_rechecks_the_file_on_disk(server: Any, tmp_path: Path) -> None:
    root = _project(tmp_path)
    mcp = root / ".mcp.json"
    mcp.write_text(CLEAN_MCP, encoding="utf-8")
    client, proc = server(root)
    client.initialize(root)
    client.open(mcp, CLEAN_MCP)
    assert client.diagnostics(mcp)["diagnostics"] == []
    mcp.write_text(REMOTE_CLEARTEXT, encoding="utf-8")  # a formatter rewrote it on save
    client.notify("textDocument/didSave", {"textDocument": {"uri": path_to_uri(mcp)}})
    assert CLEARTEXT_RULE in {d["code"] for d in client.diagnostics(mcp)["diagnostics"]}
    assert _stop(client, proc) == 0


# ---- Parity with aak check-file -------------------------------------------------------------

#: One fixture per format the server reads: a copied project and the file opened in it.
PARITY_CASES = [
    ("check_file/remote_noauth", ".mcp.json"),
    ("agent_gates/missing/node", ".claude/settings.json"),
    ("codex/danger", ".codex/config.toml"),
    ("limitations/AAK-AGENT-TRUST-012/positive", "CLAUDE.md"),
    ("agent_trust/pwn_request", ".github/workflows/review.yml"),
    ("scoped_instructions/vulnerable", ".cursor/rules/bootstrap.mdc"),
    ("agentic_skills/malicious", "skills/invoice-helper/SKILL.md"),
    ("langgraph/vulnerable", "graph.py"),
    ("cves/cve-2026-109527-mcp-python-sdk/vulnerable", "pyproject.toml"),
    ("ide_task_rce/worm", ".vscode/tasks.json"),
    ("hook_dialects/agent-plugin/vulnerable", "hooks/hooks.json"),
]


def _check_file_json(target: Path) -> dict[str, Any]:
    """`aak check-file --format json` in a subprocess, beside the server's (this
    process reads a frozen advisory feed, a subprocess the shipped one)."""
    out = subprocess.run(
        [sys.executable, "-m", "agent_audit_kit.cli", "check-file", str(target), "--format", "json", "--fail-on", "none"],
        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(REPO)},
    )
    assert out.returncode == 0, out.stderr
    return dict(json.loads(out.stdout))


def test_diagnostics_are_the_findings_check_file_reports(server: Any, tmp_path: Path) -> None:
    targets = []
    for src, rel in PARITY_CASES:
        root = tmp_path / src.replace("/", "_")
        shutil.copytree(FIXTURES / src, root)
        (root / ".git").mkdir(exist_ok=True)
        targets.append(root / rel)
    client, proc = server(tmp_path)
    client.initialize(tmp_path)
    reported = 0
    for target in targets:
        client.open(target, target.read_text(encoding="utf-8"))
        got = Counter((d["code"], d["range"]["start"]["line"] + 1) for d in client.diagnostics(target)["diagnostics"])
        want = Counter((f["ruleId"], f["lineNumber"] or 1) for f in _check_file_json(target)["findings"])
        assert got == want, target
        reported += sum(want.values())
    assert reported >= 20, "the cases must report findings"
    assert _stop(client, proc) == 0


def test_inspect_ide_on_a_file_is_check_file(tmp_path: Path) -> None:
    root = _project(tmp_path)
    mcp = root / ".mcp.json"
    mcp.write_text(REMOTE_CLEARTEXT, encoding="utf-8")
    result = CliRunner().invoke(cli, ["inspect-ide", str(mcp), "--format", "lsp"])
    assert result.exit_code == 0, result.output
    diags = json.loads(result.output)
    findings = check_buffer(mcp)
    assert [d["code"] for d in diags] == [f.rule_id for f in findings] and CLEARTEXT_RULE in {d["code"] for d in diags}
    assert {d["uri"] for d in diags} == {path_to_uri(mcp)}


# ---- The protocol on a thread ------------------------------------------------------------------


def _threaded(check: Callable[[Path, bytes | None], list[Finding]], debounce: float = 0.05) -> tuple[_Client, Any]:
    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    server = LanguageServer(os.fdopen(w_out, "wb"), check=check, debounce=debounce)
    box: dict[str, int] = {}
    thread = threading.Thread(target=lambda: box.setdefault("code", server.serve(os.fdopen(r_in, "rb"))), daemon=True)
    thread.start()
    client = _Client(os.fdopen(w_in, "wb"), os.fdopen(r_out, "rb"))

    def finish() -> int:
        client._to.close()
        thread.join(10)
        server._out.close()
        return box["code"]

    return client, finish


def test_a_result_for_replaced_text_is_dropped_and_the_new_text_checked(tmp_path: Path) -> None:
    """An edit that arrives while a check runs makes that check's result stale: it is
    never published, and the newest text is checked instead."""
    mcp = tmp_path / ".mcp.json"
    seen: list[bytes | None] = []
    started, release = threading.Event(), threading.Event()

    def slow_check(path: Path, content: bytes | None) -> list[Finding]:
        seen.append(content)
        if len(seen) == 1:
            started.set()
            assert release.wait(10)
        return []

    client, finish = _threaded(slow_check)
    client.initialize(tmp_path)
    client.open(mcp, "first")
    assert started.wait(10)
    client.change(mcp, "second", 2)
    time.sleep(0.2)  # the change is queued while the first check runs
    release.set()
    published = client.diagnostics(mcp, timeout=10)
    assert published["version"] == 2
    assert seen == [b"first", b"second"]
    client.notify("exit", {})
    assert finish() == 1  # exit without shutdown


def test_edits_spaced_inside_the_pause_are_checked_once_after_it(tmp_path: Path) -> None:
    mcp = tmp_path / ".mcp.json"
    seen: list[bytes | None] = []

    def check(path: Path, content: bytes | None) -> list[Finding]:
        seen.append(content)
        return []

    client, finish = _threaded(check, debounce=0.5)
    client.initialize(tmp_path)
    client.open(mcp, "v1")
    assert client.diagnostics(mcp, timeout=10)["version"] == 1
    for version in range(2, 6):
        client.change(mcp, f"v{version}", version)
        time.sleep(0.1)
    assert client.diagnostics(mcp, timeout=10)["version"] == 5
    assert seen == [b"v1", b"v5"]
    client.notify("exit", {})
    finish()


def test_requests_before_initialize_and_after_shutdown_are_refused(tmp_path: Path) -> None:
    client, finish = _threaded(lambda path, content: [])
    assert client.request("shutdown")["error"]["code"] == -32002
    client.initialize(tmp_path)
    assert client.request("initialize", {"capabilities": {}})["error"]["code"] == -32600
    assert client.request("shutdown")["result"] is None
    assert client.request("shutdown")["error"]["code"] == -32600
    client.notify("exit", {})
    assert finish() == 0


def test_a_cancelled_request_still_queued_is_answered_as_cancelled() -> None:
    out = io.BytesIO()
    server = LanguageServer(out, check=lambda path, content: [])
    server._handle_batch([
        ("message", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}}),
        ("message", {"jsonrpc": "2.0", "id": 2, "method": "aak/slow", "params": {}}),
        ("message", {"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {"id": 2}}),
    ])
    replies = _frames(out.getvalue())
    assert replies[0]["id"] == 1 and "result" in replies[0]
    assert replies[1] == {"jsonrpc": "2.0", "id": 2, "error": {"code": -32800, "message": "cancelled"}}


def _frames(data: bytes) -> list[dict[str, Any]]:
    stream = io.BytesIO(data)
    out = []
    while True:
        frame = framing.read_frame(stream)
        if frame.eof:
            return out
        assert frame.body is not None
        out.append(json.loads(frame.body))


@pytest.mark.parametrize(("messages", "status"), [
    (["initialize", "shutdown", "exit"], 0),
    (["initialize", "exit"], 1),
    (["initialize"], 1),  # stdin ends with no shutdown
    (["initialize", "shutdown"], 0),  # stdin ends after shutdown
])
def test_the_exit_status_follows_the_protocol(messages: list[str], status: int) -> None:
    data = b"".join(
        _frame({"jsonrpc": "2.0", "method": m, **({} if m == "exit" else {"id": i, "params": {}})})
        for i, m in enumerate(messages)
    )
    assert serve_stdio(Path("."), stdin=io.BytesIO(data), stdout=io.BytesIO()) == status


def test_garbage_and_invalid_messages_do_not_stop_the_server() -> None:
    data = (
        b"\r\n\r\n"  # blank lines between frames
        + b"Content-Length: 3\r\n\r\n{x}"  # not JSON
        + b"Content-Type: x\r\n\r\n"  # no Content-Length
        + _frame({"jsonrpc": "2.0", "id": 7, "method": 5})  # an invalid request with an id
        + _frame([1, 2])  # a batch, which LSP does not use
        + _frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    out = io.BytesIO()
    assert serve_stdio(Path("."), stdin=io.BytesIO(data), stdout=out) == 1
    replies = _frames(out.getvalue())
    logs = [m["params"]["message"] for m in replies if m.get("method") == "window/logMessage"]
    assert any("not JSON" in m for m in logs) and any("no Content-Length" in m for m in logs)
    assert any(m.get("id") == 7 and m["error"]["code"] == -32600 for m in replies)
    assert any(m.get("id") == 1 and "result" in m for m in replies)


# ---- Framing and URIs -----------------------------------------------------------------------


@pytest.mark.parametrize(("data", "why"), [
    (b"X-Pad: " + b"a" * 2_000 + b"\r\nContent-Length: 2\r\n\r\n{}", "longer than 1024 bytes"),
    (b"X: 1\r\n" * 20 + b"Content-Length: 2\r\n\r\n{}", "more than 16 header lines"),
    (b"Content-Length: 12345678901234567890123\r\n\r\n", "not a number"),
    (b"Content-Length: -2\r\n\r\n", "not a number"),
    (b"Content-Type: x\r\n\r\n", "no Content-Length"),
])
def test_a_malformed_frame_is_refused_and_the_next_one_read(data: bytes, why: str) -> None:
    stream = io.BytesIO(data + _frame({"ok": 1}))
    first = framing.read_frame(stream)
    assert first.body is None and why in first.refused
    assert json.loads(framing.read_frame(stream).body or b"") == {"ok": 1}


def test_a_truncated_body_ends_the_stream() -> None:
    assert framing.read_frame(io.BytesIO(b"Content-Length: 10\r\n\r\n{}")).eof


def test_a_frame_round_trips_non_ascii_text() -> None:
    message = {"jsonrpc": "2.0", "method": "x", "params": {"text": "café ☕"}}
    assert json.loads(framing.read_frame(io.BytesIO(framing.encode_frame(message))).body or b"") == message


@pytest.mark.skipif(os.name == "nt", reason="POSIX paths")
@pytest.mark.parametrize(("uri", "want"), [
    ("file:///tmp/my%20project/.mcp.json", "/tmp/my project/.mcp.json"),
    ("file:///tmp/a%2520b", "/tmp/a%20b"),  # decoded once
    ("file://localhost/tmp/x", "/tmp/x"),
    ("untitled:Untitled-1", None),
    ("vscode-notebook-cell:/x.ipynb#1", None),
])
def test_a_uri_names_its_file(uri: str, want: str | None) -> None:
    got = uri_to_path(uri)
    assert (None if got is None else str(got)) == want


@pytest.mark.parametrize(("uri", "want"), [
    ("file:///c%3A/Users/my%20name/.mcp.json", "c:\\Users\\my name\\.mcp.json"),
    ("file:///C:/x/.mcp.json", "C:\\x\\.mcp.json"),
    ("file://server/share/x.json", "\\\\server\\share\\x.json"),
])
def test_a_windows_uri_names_its_file(monkeypatch: pytest.MonkeyPatch, uri: str, want: str) -> None:
    """The Windows branch, run on every OS: only this module's `os` says "nt"."""
    from types import SimpleNamespace

    monkeypatch.setattr(lsp_diag, "os", SimpleNamespace(name="nt", path=os.path))
    assert str(uri_to_path(uri)) == want


def test_a_path_survives_the_round_trip_through_its_uri(tmp_path: Path) -> None:
    target = tmp_path / "a b" / "c#d%e.json"
    assert uri_to_path(path_to_uri(target)) == target


def test_a_line_is_measured_in_utf16_code_units() -> None:
    from agent_audit_kit.scanners._helpers import make_finding

    finding = make_finding(NOAUTH_RULE, ".mcp.json", "e", 2)
    (diag,) = lsp_diag.to_diagnostics([finding], "first\r\n\U0001f600ab\rthird")
    assert diag["range"] == {"start": {"line": 1, "character": 0}, "end": {"line": 1, "character": 4}}
    (past_end,) = lsp_diag.to_diagnostics([make_finding(NOAUTH_RULE, ".mcp.json", "e", 9)], "one\ntwo")
    assert past_end["range"]["start"]["line"] == 1


def test_no_severity_is_sent_as_a_hint() -> None:
    """LSP's 4 is Hint, which VS Code leaves out of the Problems panel and F8. The
    check-file path keeps AAK-INTERNAL-SCANNER-FAIL at INFO, so an INFO sent as a Hint
    showed an incomplete check as a clean file to a keyboard or screen-reader user."""
    from agent_audit_kit.models import Severity
    from agent_audit_kit.scanners._helpers import make_finding

    assert set(Severity) == set(lsp_diag._LSP_SEVERITY)
    assert 4 not in lsp_diag._LSP_SEVERITY.values()
    assert lsp_diag._LSP_SEVERITY[Severity.INFO] == lsp_diag._LSP_SEVERITY[Severity.LOW] == 3
    fail = make_finding("AAK-INTERNAL-SCANNER-FAIL", ".mcp.json", "reader refused the file", 1)
    assert fail.severity is Severity.INFO
    (diag,) = lsp_diag.to_diagnostics([fail], "{}\n")
    assert diag["severity"] == 3


def test_a_diagnostic_reads_as_the_extension_writes_its_own() -> None:
    """`[RULE-ID] SEVERITY: title: evidence`, source AgentAuditKit: the shape the VS Code
    extension's scan and SARIF diagnostics take (vscode-extension/src/messages.ts)."""
    from agent_audit_kit.scanners._helpers import make_finding

    finding = make_finding(NOAUTH_RULE, ".mcp.json", "remote: https://example.com/mcp", 2)
    (diag,) = lsp_diag.to_diagnostics([finding], "{\n  x\n}")
    assert diag["message"] == f"[{NOAUTH_RULE}] {finding.severity.value.upper()}: {finding.title}: {finding.evidence}"
    assert diag["source"] == lsp_diag.SOURCE == "AgentAuditKit"
    assert diag["code"] == NOAUTH_RULE and diag["codeDescription"] == {"href": help_uri(NOAUTH_RULE)}
    no_evidence = make_finding(NOAUTH_RULE, ".mcp.json", "", 2)
    (bare,) = lsp_diag.to_diagnostics([no_evidence], "{\n  x\n}")
    assert bare["message"] == f"[{NOAUTH_RULE}] {finding.severity.value.upper()}: {finding.title}"
    shape = (REPO / "vscode-extension" / "src" / "messages.ts").read_text(encoding="utf-8")
    assert "message: `[${ruleId}] ${severityWord.toUpperCase()}: ${title}${evidence ? `: ${evidence}` : \"\"}`," in shape
    assert 'export const DIAGNOSTIC_SOURCE = "AgentAuditKit";' in shape


def test_the_docs_page_states_the_caps_and_the_pause() -> None:
    from agent_audit_kit import fastpath

    text = (REPO / "docs" / "editors.md").read_text(encoding="utf-8")
    assert "up to 8 MiB" in text and framing.MAX_CONTENT_LENGTH == 8 * 1024 * 1024
    assert f"up to {fastpath.CONTENT_MAX_BYTES:,} bytes" in text
    assert f"pause for\n  {lsp_diag.DEBOUNCE_SECONDS} seconds" in text
