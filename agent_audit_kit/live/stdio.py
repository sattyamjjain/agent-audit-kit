"""The stdio transport of `aak scan --live`: one approved server process, newline-framed JSON-RPC.

The process is started through `mcp_wire.process.ManagedProcess` (its own
process group, a reader thread, a stderr ring buffer) in a temporary directory
with the environment `inventory.stdio_env` builds, and stopped with everything
left in its group when the session ends. Every message goes out through
`guard.checked`. A request the server sends (to sample a model, elicit input,
ask for roots, or ping) is answered `-32601`; a
notification is read and dropped; a line that is not JSON is skipped, as a
client skips a server's stray log line.

Bounds: a line over `framing.MAX_LINE_BYTES` (4 MiB), or more than
`max_bytes` (16 MiB) from the server in all, ends the session as a failure.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any

from agent_audit_kit.live.guard import checked
from agent_audit_kit.live.session import Failed, HttpStatus, LiveOutcome, NoAnswer, PeerGone, Reply
from agent_audit_kit.mcp_wire import jsonrpc
from agent_audit_kit.mcp_wire.framing import MAX_LINE_BYTES, Line, frame
from agent_audit_kit.mcp_wire.process import TIMEOUT, ManagedProcess, ProcessGone

_MIB = 1024 * 1024
#: How long a server that closed its output gets to be seen to exit (`StdioChannel.exited`).
EXIT_WAIT = 2.0


class StdioChannel:
    """A started server process. Raises `Failed` when the program cannot start."""

    kind = "stdio"

    def __init__(self, argv: Sequence[str], *, cwd: str, env: Mapping[str, str], max_bytes: int) -> None:
        self._argv = list(argv)
        self._cwd = cwd
        self._env = dict(env)
        self._budget = max_bytes
        self._next_id = 0
        self._restarted = False
        self.proc = self._start(max_bytes)

    def _start(self, max_bytes: int) -> ManagedProcess:
        try:
            return ManagedProcess(self._argv, cwd=self._cwd, env=self._env, max_bytes=max_bytes)
        except OSError as exc:
            raise Failed(f"could not start {self._argv[0]!r}: {exc.strerror or exc}") from exc

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self.proc.send(frame(checked(message)))
        except ProcessGone as exc:
            raise PeerGone(f"the server closed its input ({self._status()})") from exc

    def _status(self) -> str:
        code = self.proc.poll()
        return "still running" if code is None else f"exit status {code}"

    def call(self, method: str, params: dict[str, Any] | None, timeout: float) -> Reply:
        self._next_id += 1
        request_id = self._next_id
        self._send(jsonrpc.request(method, params, request_id))
        want = jsonrpc.id_key(request_id)
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise NoAnswer(f"no answer to {method} within {timeout:.0f} s")
            item = self.proc.next_line(left)
            if item is TIMEOUT:
                continue
            if item is None:
                if self.proc.over_cap:
                    raise Failed(f"the server wrote more than {self._budget // _MIB} MiB")
                raise PeerGone(f"the server closed its output before answering {method} ({self._status()})")
            assert isinstance(item, Line)
            if item.oversized:
                raise Failed(f"the server wrote a line of {item.size:,} bytes, over the {MAX_LINE_BYTES // _MIB} MiB cap")
            parsed = jsonrpc.parse_body(item.data)
            if parsed.error is not None or parsed.batch:
                continue
            message = parsed.messages[0]
            if message.kind == jsonrpc.REQUEST:
                self._send(jsonrpc.error_response(
                    message.id, jsonrpc.METHOD_NOT_FOUND, "aak scan --live answers no server request",
                ))
            elif message.kind in (jsonrpc.RESULT, jsonrpc.ERROR) and jsonrpc.id_key(message.id) == want:
                return Reply(message.result, message.error)

    def notify(self, method: str, params: dict[str, Any] | None) -> None:
        self._send(jsonrpc.notification(method, params))

    def negotiated(self, version: str, modern: bool) -> None:
        """Nothing to change on stdio: the version travels in the messages."""

    def exited(self) -> bool:
        """Whether the server has exited. One seen to close its output is given
        `EXIT_WAIT` seconds to be: Windows closes a process's pipes before its exit
        status is set, so asked at once, a server that exited on the version probe
        still read as running there, and was sent `initialize` instead of being
        started again."""
        return self.proc.exited(wait=EXIT_WAIT if self.proc.output_ended else 0.0)

    def restart(self) -> bool:
        """Start the server once more (after it exited on the version probe)."""
        if self._restarted:
            return False
        self._restarted = True
        left = max(self._budget - self.proc.received, 0)
        self.proc.stop()
        self.proc = self._start(left)
        return True

    def legacy_refused(self, exc: HttpStatus) -> LiveOutcome:
        return exc

    def stderr_tail(self) -> str:
        return self.proc.stderr_tail()

    def close(self) -> None:
        self.proc.stop()
