"""Editor diagnostics: `aak inspect-ide` and its stdio language server (`--serve`).

The server checks each open buffer through the path `aak check-file` takes
(`commands.check_file.configured_check`, then `fastpath.check_file` with the buffer
as its content), so an editor shows exactly the findings the command prints for
that file: the same kind and scanners, the same project root (the nearest
`.agent-audit-kit.yml`, `.git` or client path above the file, not the editor's
workspace folder), the same config keys and severity floor, and what `aak scan`
suppresses there (the project's waivers and baseline, and the buffer's own
`aak-ignore` comments), and the findings of advisory-tier rules it leaves out
(`rules/tiers.py`; the config's `include-advisory` shows them). There is no second
detection path. A diagnostic list has no place for a count, so the hidden ones
are not counted here; `aak check-file` says how many.

The server, in the Language Server Protocol 3.17:

- `initialize` answers with full-text sync (`openClose`, `change: 1`, `save`
  without text) and `serverInfo.version`; diagnostics are pushed
  (`textDocument/publishDiagnostics`), the pull model is not offered.
- `didOpen` checks the buffer at once; `didChange` keeps the newest full text and
  checks it once the edits pause for `DEBOUNCE_SECONDS`; `didSave` checks the saved
  file and, after the pause, every other open buffer, whose context it may be;
  `didClose` clears the file's diagnostics and forgets it.
- A reader thread queues the messages, so edits that arrive during a check are
  coalesced into one check of the newest text, and a result for text the editor
  has already replaced is dropped, never published. `$/cancelRequest` answers a
  request still queued with `RequestCancelled`.
- `shutdown` then `exit` stops it with status 0; `exit` alone, or the end of
  stdin, with status 1.

Limits: a frame is read up to `framing.MAX_CONTENT_LENGTH` (8 MiB) and a longer one
is skipped; a buffer is checked up to `fastpath.CONTENT_MAX_BYTES` (2,000,000 bytes)
and a larger one gets no diagnostics and one warning. A file of kind `other` is
answered with no diagnostics before any scanner loads.
"""

from __future__ import annotations

import os
import queue
import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any
from urllib.parse import unquote, urlsplit

from agent_audit_kit import __version__
from agent_audit_kit.ide.framing import encode_frame, read_frame
from agent_audit_kit.mcp_wire import jsonrpc
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.links import help_uri

__all__ = [
    "DEBOUNCE_SECONDS",
    "LanguageServer",
    "SERVER_NAME",
    "SOURCE",
    "check_buffer",
    "diagnostics_for",
    "path_to_uri",
    "serve_stdio",
    "to_diagnostics",
    "uri_to_path",
]

#: The `source` of every diagnostic: the name the VS Code extension gives its scan
#: and SARIF diagnostics too, so the Problems panel shows one source for AAK.
SOURCE = "AgentAuditKit"

#: The `serverInfo.name` the server answers `initialize` with: the program's name.
SERVER_NAME = "agent-audit-kit"

#: How long the edits to a buffer must pause before it is checked, in seconds.
DEBOUNCE_SECONDS = 0.3

#: LSP's own error codes, beside JSON-RPC's.
SERVER_NOT_INITIALIZED = -32002
REQUEST_CANCELLED = -32800

#: `window/showMessage` and `window/logMessage` types.
_ERROR, _WARNING, _INFO = 1, 2, 3

#: LSP's DiagnosticSeverity per AAK severity. Never 4 (Hint): VS Code leaves a Hint
#: out of the Problems panel and F8, and AAK-INTERNAL-SCANNER-FAIL is INFO, so an
#: incomplete check would reach a keyboard or screen-reader user as a clean file.
_LSP_SEVERITY: dict[Severity, int] = {
    Severity.CRITICAL: 1,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 3,
}

#: The line breaks LSP counts: `\r\n`, `\r` and `\n`, and no others.
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


# ---- Paths and URIs -------------------------------------------------------------------


def uri_to_path(uri: str) -> Path | None:
    """The file a `file:` URI names, percent-decoded once; None for any other scheme
    (`untitled:`, a notebook cell), which has no file to judge.

    `file:///c%3A/x` and `file:///C:/x` both give `C:\\x` on Windows, and
    `file://host/share/x` gives the UNC path `\\\\host\\share\\x`.
    """
    try:
        parts = urlsplit(uri)
    except ValueError:
        return None
    if parts.scheme.lower() != "file":
        return None
    text = unquote(parts.path)
    if parts.netloc and parts.netloc.lower() != "localhost":
        text = "//" + unquote(parts.netloc) + text
    if os.name == "nt":
        if re.match(r"/[A-Za-z]:", text):
            text = text[1:]
        text = text.replace("/", "\\")
    return Path(text) if text else None


def path_to_uri(path: Path) -> str:
    """A file's `file:` URI, percent-encoded."""
    return Path(os.path.abspath(path)).as_uri()


# ---- One file's diagnostics ---------------------------------------------------------------


class _Lines:
    """A text's lines, each line's length in UTF-16 code units (LSP's default
    position encoding) measured once, however many findings sit on it."""

    def __init__(self, text: str | None) -> None:
        self._lines = _LINE_BREAK.split(text) if text is not None else []
        self._lengths: dict[int, int] = {}

    def locate(self, line_number: int | None) -> tuple[int, int]:
        """A finding's 1-based line as `(0-based line, its length)`, kept inside the text."""
        line = max(0, (line_number or 1) - 1)
        if not self._lines:
            return line, 0
        line = min(line, len(self._lines) - 1)
        if line not in self._lengths:
            self._lengths[line] = len(self._lines[line].encode("utf-16-le", "surrogatepass")) // 2
        return line, self._lengths[line]


def to_diagnostics(findings: list[Finding], text: str | None) -> list[dict[str, Any]]:
    """Findings on one file as LSP diagnostics, positioned in `text`, the file's
    content (None when it could not be read: each range is then empty)."""
    lines = _Lines(text)
    return [_diagnostic(f, lines) for f in findings]


def _diagnostic(finding: Finding, lines: _Lines) -> dict[str, Any]:
    """One finding as an LSP `Diagnostic`: its line from column 0 to the line's end,
    the rule id as `code`, the rule's page as `codeDescription.href`, AAK's severity
    in the message and in `data`.

    The message is `[RULE-ID] SEVERITY: title: evidence`, the shape the VS Code
    extension gives its scan and SARIF diagnostics (`diagnosticShape` in
    vscode-extension/src/messages.ts), so the three read alike."""
    line, end = lines.locate(finding.line_number)
    severity = finding.severity
    message = f"[{finding.rule_id}] {severity.value.upper()}: {finding.title}"
    if finding.evidence:
        message += f": {finding.evidence}"
    return {
        "range": {"start": {"line": line, "character": 0}, "end": {"line": line, "character": end}},
        "severity": _LSP_SEVERITY.get(severity, 2),
        "code": finding.rule_id,
        "codeDescription": {"href": help_uri(finding.rule_id)},
        "source": SOURCE,
        "message": message,
        "data": {"severity": severity.value},
    }


def check_buffer(path: Path, content: bytes | None = None) -> list[Finding]:
    """The findings `aak check-file PATH` reports, for `content` when given, else for
    the file on disk.

    A file of kind `other` gets none before any scanner loads.

    Raises:
        Exception: What makes `aak check-file` exit 2: a malformed config, an
            unreadable file, content over `fastpath.CONTENT_MAX_BYTES`.
    """
    from agent_audit_kit import fastpath, filekinds

    if fastpath.kind_of(path).kind == filekinds.OTHER:
        return []
    from agent_audit_kit.commands.check_file import configured_check, reported_findings

    check, floor, _fail_on = configured_check(path, content=content)
    return reported_findings(check, floor)


def _file_text(path: Path) -> str | None:
    """A file's text for positioning its diagnostics, read up to the check's cap."""
    from agent_audit_kit.fastpath import CONTENT_MAX_BYTES
    from agent_audit_kit.scanners._helpers import read_text_capped

    try:
        return read_text_capped(path, CONTENT_MAX_BYTES, errors="replace")
    except OSError:
        return None


def diagnostics_for(target: Path) -> list[dict[str, Any]]:
    """LSP diagnostics for a file or a directory, each with its file's `uri`.

    A file is checked as `aak check-file` checks it (`check_buffer`). A directory is
    scanned as `aak scan` scans it, with what `aak scan` would suppress there (its
    `aak-ignore` comments, waivers and baseline; a malformed suppression config
    hides nothing, the safe direction for diagnostics) and the advisory tier it
    applies, every other finding listed.
    """
    target = Path(os.path.abspath(target))
    if target.is_file():
        uri = path_to_uri(target)
        return [{"uri": uri, **d} for d in to_diagnostics(check_buffer(target), _file_text(target))]
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.commands._common import _load_config
    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.policy.merge import layered_config
    from agent_audit_kit.suppression import apply_project_suppressions

    # The org policy as `aak scan` applies it (`_policy_scan`); one that cannot be
    # used changes nothing here, the safe direction for diagnostics.
    policy_run = _policy_scan.quiet_project(target, walk=True)
    # The root config's rule and path lists, as `aak scan` reads them; a config that
    # cannot be read filters nothing (the safe direction for diagnostics).
    try:
        rules, excludes, ignores = _policy_scan.config_lists(policy_run, _load_config(None, target))
    except Exception:  # noqa: BLE001 - see above
        rules = excludes = ignores = None
    result = run_scan(project_root=target, rules=rules, exclude_rules=excludes, ignore_paths=ignores,
                      org_policy=policy_run.policy, drop=_policy_scan.drop_filter(policy_run))
    result.findings.extend(_policy_scan.refused_findings(policy_run, target))
    try:
        apply_project_suppressions(
            result, target, adjust=lambda settings: _policy_scan.clamp_suppressions(policy_run, settings),
        )
    except ValueError:
        pass
    try:
        _policy_scan.hide(policy_run, result, layered_config(_load_config(None, target), policy_run.policy))
    except Exception:  # noqa: BLE001 - a config that cannot be read hides nothing (the safe direction)
        pass
    _policy_scan.apply(policy_run, result)
    by_file: dict[str, list[Finding]] = {}
    for finding in result.findings:
        if finding.file_path:
            by_file.setdefault(finding.file_path, []).append(finding)
    out: list[dict[str, Any]] = []
    for rel, findings in by_file.items():
        uri = path_to_uri(target / rel)
        out += [{"uri": uri, **d} for d in to_diagnostics(findings, _file_text(target / rel))]
    return out


# ---- The server ---------------------------------------------------------------------------


@dataclass
class _Document:
    """An open buffer."""

    uri: str
    path: Path
    text: str
    version: int | None
    #: Bumped by every open, change and save: a result for an older one is stale.
    generation: int = 0
    #: When to check it next (the server's clock), or None when it is up to date.
    due: float | None = None
    #: Check the saved file rather than the buffer, once (after `didSave`).
    from_disk: bool = False


#: What the reader thread queues: ("message", obj), ("refused", why), ("eof", None).
_Item = tuple[str, Any]


def _read_into(stream: IO[bytes], inbox: queue.Queue[_Item]) -> None:
    """The reader thread: frames from `stream`, parsed, onto `inbox`."""
    from agent_audit_kit.scanners._helpers import loads_json

    while True:
        try:
            frame = read_frame(stream)
        except (OSError, ValueError):
            inbox.put(("eof", None))
            return
        if frame.eof:
            inbox.put(("eof", None))
            return
        if frame.body is None:
            inbox.put(("refused", f"skipped a message: {frame.refused}"))
            continue
        try:
            inbox.put(("message", loads_json(frame.body, None)))
        except (ValueError, RecursionError):
            inbox.put(("refused", "skipped a message that is not JSON"))


class LanguageServer:
    """The stdio language server. `serve(stdin)` runs it until `exit` or the end of
    the input and returns the exit status.

    Args:
        output: Where frames are written (stdout's binary buffer).
        root: The workspace folder when `initialize` names none.
        debounce: `DEBOUNCE_SECONDS`, smaller in tests.
        check: `check_buffer`, replaceable in tests.
        clock: A monotonic clock.
    """

    def __init__(
        self,
        output: IO[bytes],
        *,
        root: Path | None = None,
        debounce: float = DEBOUNCE_SECONDS,
        check: Callable[[Path, bytes | None], list[Finding]] = check_buffer,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._out = output
        self.root = root
        self._debounce = debounce
        self._check = check
        self._clock = clock
        self._docs: dict[str, _Document] = {}
        self._results: dict[str, tuple[int, int | None, list[dict[str, Any]]]] = {}
        self._warned: set[tuple[str, str]] = set()
        self._initialized = False
        self._shutdown = False
        self._exit_code: int | None = None
        self.reader: threading.Thread | None = None

    # -- output --

    def _send(self, message: dict[str, Any]) -> None:
        self._out.write(encode_frame(message))
        self._out.flush()

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        self._send(jsonrpc.notification(method, params))

    def _log(self, kind: int, text: str) -> None:
        self._notify("window/logMessage", {"type": kind, "message": text})

    def _warn_once(self, uri: str, text: str) -> None:
        if (uri, text) not in self._warned:
            self._warned.add((uri, text))
            self._notify("window/showMessage", {"type": _WARNING, "message": text})

    def _publish(self, uri: str, diagnostics: list[dict[str, Any]], version: int | None = None) -> None:
        params: dict[str, Any] = {"uri": uri, "diagnostics": diagnostics}
        if version is not None:
            params["version"] = version
        self._notify("textDocument/publishDiagnostics", params)

    # -- the loop --

    def serve(self, stream: IO[bytes]) -> int:
        """Read `stream` on a thread and answer until `exit` or its end."""
        inbox: queue.Queue[_Item] = queue.Queue()
        self.reader = threading.Thread(target=_read_into, args=(stream, inbox), name="aak-lsp-reader", daemon=True)
        self.reader.start()
        while self._exit_code is None:
            self._handle_batch(self._receive(inbox))
            if self._exit_code is not None:
                break
            self._flush_results()
            self._check_one_due()
        return self._exit_code if self._exit_code is not None else 1

    def _wait(self) -> float | None:
        """How long to wait for a message: 0 with a result to publish, else until the
        next check falls due, else for ever (None)."""
        if self._results:
            return 0.0
        due = [d.due for d in self._docs.values() if d.due is not None]
        return None if not due else max(0.0, min(due) - self._clock())

    def _receive(self, inbox: queue.Queue[_Item]) -> list[_Item]:
        wait = self._wait()
        batch: list[_Item] = []
        try:
            batch.append(inbox.get_nowait() if wait == 0.0 else inbox.get(timeout=wait))
        except queue.Empty:
            return batch
        while True:
            try:
                batch.append(inbox.get_nowait())
            except queue.Empty:
                return batch

    def _handle_batch(self, batch: list[_Item]) -> None:
        cancelled = set()
        for kind, obj in batch:
            if kind == "message" and isinstance(obj, dict) and obj.get("method") == "$/cancelRequest":
                params = obj.get("params")
                key = jsonrpc.id_key(params.get("id")) if isinstance(params, dict) else None
                if key is not None:
                    cancelled.add(key)
        for kind, obj in batch:
            if self._exit_code is not None:
                return
            if kind == "eof":
                self._exit_code = 0 if self._shutdown else 1
            elif kind == "refused":
                self._log(_ERROR, f"agent-audit-kit {obj}")
            else:
                self._handle(jsonrpc.classify(obj), cancelled)

    def _handle(self, msg: jsonrpc.Message, cancelled: set[Any]) -> None:
        if msg.kind == jsonrpc.INVALID:
            raw_id = msg.obj.get("id") if isinstance(msg.obj, dict) else None
            if jsonrpc.is_request_id(raw_id):
                self._send(jsonrpc.error_response(raw_id, jsonrpc.INVALID_REQUEST, msg.problem or "invalid"))
            else:
                self._log(_ERROR, f"agent-audit-kit skipped an invalid message: {msg.problem}")
            return
        if msg.kind == jsonrpc.REQUEST:
            if jsonrpc.id_key(msg.id) in cancelled:
                self._send(jsonrpc.error_response(msg.id, REQUEST_CANCELLED, "cancelled"))
                return
            self._request(msg)
        elif msg.kind == jsonrpc.NOTIFICATION:
            self._notification(msg)
        # A response: the server sends no requests, so there is nothing to match.

    def _request(self, msg: jsonrpc.Message) -> None:
        if msg.method == "initialize":
            if self._initialized:
                self._send(jsonrpc.error_response(msg.id, jsonrpc.INVALID_REQUEST, "initialize was already sent"))
                return
            self._initialize(msg)
        elif not self._initialized:
            self._send(jsonrpc.error_response(msg.id, SERVER_NOT_INITIALIZED, "initialize first"))
        elif self._shutdown:
            self._send(jsonrpc.error_response(msg.id, jsonrpc.INVALID_REQUEST, "the server is shutting down"))
        elif msg.method == "shutdown":
            self._shutdown = True
            self._docs.clear()
            self._results.clear()
            self._send({"jsonrpc": jsonrpc.JSONRPC_VERSION, "id": msg.id, "result": None})
        else:
            self._send(jsonrpc.error_response(msg.id, jsonrpc.METHOD_NOT_FOUND, f"{msg.method} is not supported"))

    def _initialize(self, msg: jsonrpc.Message) -> None:
        params = msg.params
        root = None
        if isinstance(params.get("rootUri"), str):
            root = uri_to_path(params["rootUri"])
        folders = params.get("workspaceFolders")
        if root is None and isinstance(folders, list) and folders and isinstance(folders[0], dict):
            uri = folders[0].get("uri")
            root = uri_to_path(uri) if isinstance(uri, str) else None
        if root is None and isinstance(params.get("rootPath"), str) and params["rootPath"]:
            root = Path(params["rootPath"])
        if root is not None:
            self.root = root
        self._initialized = True
        self._send({
            "jsonrpc": jsonrpc.JSONRPC_VERSION,
            "id": msg.id,
            "result": {
                "capabilities": {
                    "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": False}},
                },
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        })

    def _notification(self, msg: jsonrpc.Message) -> None:
        if msg.method == "exit":
            self._exit_code = 0 if self._shutdown else 1
            return
        if not self._initialized or self._shutdown:
            return
        doc_params = msg.params.get("textDocument")
        doc_params = doc_params if isinstance(doc_params, dict) else {}
        uri = doc_params.get("uri")
        if not isinstance(uri, str):
            return
        if msg.method == "textDocument/didOpen":
            self._open(uri, doc_params)
        elif msg.method == "textDocument/didChange":
            self._change(uri, doc_params, msg.params.get("contentChanges"))
        elif msg.method == "textDocument/didSave":
            self._save(uri)
        elif msg.method == "textDocument/didClose":
            self._close(uri)

    # -- documents --

    def _open(self, uri: str, params: dict[str, Any]) -> None:
        text = params.get("text")
        path = uri_to_path(uri)
        if not isinstance(text, str) or path is None:
            return
        version = params.get("version")
        doc = _Document(uri, path, text, version if isinstance(version, int) else None)
        old = self._docs.get(uri)
        doc.generation = old.generation + 1 if old else 0
        doc.due = self._clock()
        self._docs[uri] = doc

    def _change(self, uri: str, params: dict[str, Any], changes: object) -> None:
        doc = self._docs.get(uri)
        if doc is None or not isinstance(changes, list):
            return
        full = [c["text"] for c in changes if isinstance(c, dict) and "range" not in c and isinstance(c.get("text"), str)]
        if not full:
            return  # only ranged edits: the server asked for full text, so none should come
        doc.text = full[-1]
        version = params.get("version")
        doc.version = version if isinstance(version, int) else None
        doc.generation += 1
        doc.from_disk = False
        doc.due = self._clock() + self._debounce

    def _save(self, uri: str) -> None:
        now = self._clock()
        for other in self._docs.values():
            if other.uri == uri:
                other.generation += 1
                other.from_disk = True
                other.due = now
            elif other.due is None or other.due > now + self._debounce:
                other.due = now + self._debounce

    def _close(self, uri: str) -> None:
        self._docs.pop(uri, None)
        self._results.pop(uri, None)
        self._warned = {w for w in self._warned if w[0] != uri}
        self._publish(uri, [])

    # -- checks --

    def _flush_results(self) -> None:
        results, self._results = self._results, {}
        for uri, (generation, version, diagnostics) in results.items():
            doc = self._docs.get(uri)
            if doc is not None and doc.generation == generation:
                self._publish(uri, diagnostics, version)

    def _check_one_due(self) -> None:
        now = self._clock()
        due = [d for d in self._docs.values() if d.due is not None and d.due <= now]
        if not due:
            return
        doc = min(due, key=lambda d: d.due or 0.0)
        doc.due = None
        content = None if doc.from_disk else doc.text.encode("utf-8", "surrogatepass")
        doc.from_disk = False
        try:
            findings = self._check(doc.path, content)
        except Exception as exc:  # noqa: BLE001 — an unreadable file or a bad config: say so, keep serving
            self._warn_once(doc.uri, f"AgentAuditKit did not check {doc.path.name}: {exc}")
            findings = []
        self._results[doc.uri] = (doc.generation, doc.version, to_diagnostics(findings, doc.text))


def serve_stdio(root: Path, *, stdin: IO[bytes] | None = None, stdout: IO[bytes] | None = None) -> int:
    """Run the language server on stdin and stdout; return its exit status.

    Frames go to stdout's binary buffer, and `sys.stdout` points at stderr meanwhile,
    so nothing a scanner prints can corrupt the stream.

    After `exit` the reader thread can still be blocked reading a pipe the editor
    keeps open, and no read on a pipe can be interrupted; the interpreter would then
    abort at shutdown waiting for stdin's lock. So when the reader has not finished,
    the process flushes its output and ends here with `os._exit`.
    """
    out = stdout if stdout is not None else sys.stdout.buffer
    saved = sys.stdout
    sys.stdout = sys.stderr
    try:
        server = LanguageServer(out, root=Path(os.path.abspath(root)))
        code = server.serve(stdin if stdin is not None else sys.stdin.buffer)
    finally:
        sys.stdout = saved
    if server.reader is not None:
        server.reader.join(0.2)
        if server.reader.is_alive():
            out.flush()
            sys.stderr.flush()
            os._exit(code)
    return code
