"""A child process that speaks a line protocol on its pipes, and everything it starts.

`ManagedProcess` starts a command in a process group of its own (a new session
on POSIX, `CREATE_NEW_PROCESS_GROUP` on Windows), so whatever it starts in turn
can be stopped with it. A reader thread splits its stdout into lines
(`framing.LineSplitter`) onto a queue, because a pipe cannot be `select`ed on
Windows; a second thread keeps the last `STDERR_RING_BYTES` of its stderr, which
is read only to explain a failure.

Bounds: each line is capped (`max_line_bytes`), and so is everything read from
stdout (`max_bytes`): past it the reader stops, `over_cap` is set and the queue
ends, so a peer that floods its pipe costs the cap and no more.

A relay (the stdio proxy) passes `on_stdout` instead: every chunk read goes to
it unsplit, nothing is queued but the end marker, and no total cap applies,
since a session can carry any amount; and `inherit_stderr` hands the child this
process's own stderr rather than a pipe and ring.

Stopping follows MCP's stdio shutdown: close the child's stdin, give it
`grace` seconds to exit, then signal the whole group, SIGTERM and after another
`grace` seconds SIGKILL. The group is signalled even when the child itself
exited, since a grandchild it left running is still in it. A process that left
the group (a daemon that called `setsid`) is out of reach, and is not stopped.
On Windows the child is put in a job object as it starts, and stopping ends the
job, which holds every process it started, the child gone or not; where no job
could be made, `taskkill /T /F` ends the tree while the child still runs, then
`Popen.kill`. `taskkill /T` walks the tree from the child, so once the child had
exited it found nothing, and a grandchild it left kept running. A process the
child starts before it is put in the job (the instant after it starts) is not
in it.

Users: `aak scan --live` (`agent_audit_kit/live/stdio.py`) and `aak proxy
--stdio` (`agent_audit_kit/proxy/stdio_proxy.py`).
"""

from __future__ import annotations

import os
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import IO, Any

from agent_audit_kit.mcp_wire.framing import MAX_LINE_BYTES, Line, LineSplitter

STDERR_RING_BYTES = 64 * 1024
READ_SIZE = 65536
#: How long `stop` gives the child after closing its stdin, and the group after SIGTERM.
SHUTDOWN_GRACE = 2.0
_POLL = 0.02


class ProcessGone(OSError):
    """The child's stdin is closed: it exited, or closed the pipe."""


#: What `next_line` returns when nothing arrived before its timeout.
TIMEOUT = object()


def _taskkill() -> str:
    """taskkill's absolute path in the Windows system folder: started by its bare name,
    Windows would look in the current directory before the system folder."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or "C:\\Windows"
    return os.path.join(root, "System32", "taskkill.exe")


class ManagedProcess:
    """One started child and its pipes.

    Args:
        argv: The program and its arguments; run without a shell.
        cwd: Its working directory.
        env: Its whole environment (nothing is inherited beyond this).
        max_line_bytes: The longest stdout line kept whole.
        max_bytes: How much of its stdout is read at most.
        on_stdout: When given, called with each chunk of stdout as read, in
            order and unsplit; `lines` then only ever receives the end marker
            (None), and `max_bytes` does not apply. If it raises OSError (its
            own reader went away), the child's stdout is closed, so the child's
            next write fails as it would have without a relay in between.
        inherit_stderr: The child writes to this process's stderr directly;
            `stderr_tail` is then empty.

    Raises:
        OSError: The program could not be started.
    """

    def __init__(
        self,
        argv: Sequence[str],
        *,
        cwd: str,
        env: Mapping[str, str],
        max_line_bytes: int = MAX_LINE_BYTES,
        max_bytes: int = 16 * 1024 * 1024,
        on_stdout: Callable[[bytes], None] | None = None,
        inherit_stderr: bool = False,
    ) -> None:
        self._max_line = max_line_bytes
        self._max_bytes = max_bytes
        self._on_stdout = on_stdout
        self.received = 0
        self.over_cap = False
        self.lines: queue.Queue[Line | None] = queue.Queue()
        self._stderr = bytearray()
        self._stderr_lock = threading.Lock()
        self._stopped = False
        group: dict[str, Any] = (
            {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200)}
            if os.name == "nt" else {"start_new_session": True}
        )
        # An argv list and no shell; the caller decides what may be started.
        self._proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None if inherit_stderr else subprocess.PIPE,
            cwd=cwd,
            env=dict(env),
            close_fds=True,
            **group,
        )
        self._job = _windows_job(self._proc)
        self._output_ended = threading.Event()
        self._threads = [threading.Thread(target=self._read_stdout, name=f"mcp-stdout-{self.pid}", daemon=True)]
        if not inherit_stderr:
            self._threads.append(
                threading.Thread(target=self._read_stderr, name=f"mcp-stderr-{self.pid}", daemon=True))
        for thread in self._threads:
            thread.start()

    @property
    def pid(self) -> int:
        return self._proc.pid

    def poll(self) -> int | None:
        """The exit status, or None while the child runs."""
        return self._proc.poll()

    def exited(self, wait: float = 0.0) -> bool:
        """Whether the child has exited, waiting up to `wait` seconds for it to."""
        if self._proc.poll() is not None:
            return True
        if wait <= 0:
            return False
        try:
            self._proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            return False
        return True

    @property
    def output_ended(self) -> bool:
        """Whether the reader is done with the child's stdout: the stream ended, or
        the reader stopped at `max_bytes`."""
        return self._output_ended.is_set()

    def send(self, data: bytes) -> None:
        """Write `data` to the child's stdin and flush it.

        Raises:
            ProcessGone: The pipe is closed.
        """
        stdin = self._proc.stdin
        if stdin is None or self._stopped:
            raise ProcessGone("the process's stdin is closed")
        try:
            stdin.write(data)
            stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as exc:
            raise ProcessGone(f"the process closed its stdin ({type(exc).__name__})") from exc

    def close_stdin(self) -> None:
        """Close the child's stdin and leave it running: the end of its input,
        which is how an MCP client starts a stdio server's shutdown."""
        stdin = self._proc.stdin
        if stdin is not None:
            try:
                stdin.close()
            except OSError:
                pass

    def send_signal(self, sig: int) -> None:
        """Pass `sig` on as a terminal passes one to a foreground job: to the
        child's whole process group on POSIX. Windows has no such signals; there
        SIGINT and SIGBREAK become a Ctrl+Break to the child's process group,
        and anything else ends the tree as `stop` does."""
        if os.name != "nt":
            _signal_group(self._proc.pid, sig)
            return
        if sig in (signal.SIGINT, getattr(signal, "SIGBREAK", -1)):
            try:
                os.kill(self._proc.pid, getattr(signal, "CTRL_BREAK_EVENT", 1))
            except OSError:
                pass
            return
        self._stop_windows_tree(0.0)

    def next_line(self, timeout: float) -> Line | None | object:
        """The next stdout line; None at the end of stdout; `TIMEOUT` when none came in time."""
        try:
            return self.lines.get(timeout=max(timeout, 0.0))
        except queue.Empty:
            return TIMEOUT

    def stderr_tail(self) -> str:
        """The last `STDERR_RING_BYTES` the child wrote to stderr, decoded leniently."""
        with self._stderr_lock:
            return bytes(self._stderr).decode("utf-8", errors="replace")

    def _read_stdout(self) -> None:
        if self._on_stdout is not None:
            self._relay_stdout(self._on_stdout)
            return
        splitter = LineSplitter(self._max_line)
        stream = self._proc.stdout
        try:
            while stream is not None:
                chunk = read_some(stream)
                if not chunk:
                    break
                self.received += len(chunk)
                if self.received > self._max_bytes:
                    self.over_cap = True
                    break
                for line in splitter.feed(chunk):
                    self.lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            if not self.over_cap:
                tail = splitter.close()
                if tail is not None:
                    self.lines.put(tail)
            self._output_ended.set()
            self.lines.put(None)

    def _relay_stdout(self, sink: Callable[[bytes], None]) -> None:
        stream = self._proc.stdout
        try:
            while stream is not None:
                chunk = read_some(stream)
                if not chunk:
                    break
                self.received += len(chunk)
                sink(chunk)
        except (OSError, ValueError):
            if stream is not None:
                try:
                    stream.close()  # the child's next write now fails, as it would have
                except OSError:
                    pass
        finally:
            self._output_ended.set()
            self.lines.put(None)

    def _read_stderr(self) -> None:
        stream = self._proc.stderr
        try:
            while stream is not None:
                chunk = read_some(stream)
                if not chunk:
                    return
                with self._stderr_lock:
                    self._stderr += chunk
                    excess = len(self._stderr) - STDERR_RING_BYTES
                    if excess > 0:
                        del self._stderr[:excess]
        except (OSError, ValueError):
            return

    def stop(self, grace: float | None = None) -> None:
        """Stop the child and every process left in its group (the module docstring
        has the order). `grace` is `SHUTDOWN_GRACE` when None. Safe to call twice."""
        if self._stopped:
            return
        self._stopped = True
        grace = SHUTDOWN_GRACE if grace is None else grace
        stdin = self._proc.stdin
        if stdin is not None:
            try:
                stdin.close()
            except OSError:
                pass
        try:
            self._proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
        if os.name == "nt":
            self._stop_windows_tree(grace)
        else:
            self._stop_posix_group(grace)
        for thread in self._threads:
            thread.join(timeout=1.0)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None and not any(t.is_alive() for t in self._threads):
                try:
                    stream.close()
                except OSError:
                    pass

    def _stop_posix_group(self, grace: float) -> None:
        group = self._proc.pid  # a new session's id is its leader's pid
        if not _signal_group(group, signal.SIGTERM):
            self._reap(grace)
            return
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            self._proc.poll()
            if not _group_alive(group):
                break
            time.sleep(_POLL)
        _signal_group(group, getattr(signal, "SIGKILL", signal.SIGTERM))
        self._reap(grace)

    def _stop_windows_tree(self, grace: float) -> None:
        job, self._job = self._job, None
        if job is not None:
            _end_job(job)
        elif self._proc.poll() is None:
            try:
                subprocess.run(
                    [_taskkill(), "/T", "/F", "/PID", str(self._proc.pid)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            self._proc.kill()
        except OSError:
            pass
        self._reap(grace)

    def _reap(self, grace: float) -> None:
        try:
            self._proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                self._proc.kill()
                self._proc.wait(timeout=grace)
            except (OSError, subprocess.TimeoutExpired):
                pass


def read_some(stream: IO[bytes]) -> bytes:
    """Up to `READ_SIZE` bytes, returning as soon as any are available; b"" at
    the end of the stream."""
    read1 = getattr(stream, "read1", None)
    if read1 is not None:
        return bytes(read1(READ_SIZE))
    return os.read(stream.fileno(), READ_SIZE)


def _signal_group(group: int, sig: int) -> bool:
    """Send `sig` to process group `group`; False when the group is empty."""
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return False
    try:
        killpg(group, sig)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _group_alive(group: int) -> bool:
    return _signal_group(group, 0)


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL

    def _windows_job(proc: subprocess.Popen[bytes]) -> int | None:
        """A job object holding `proc`, which the processes it starts join; None
        where none could be made or `proc` could not be put in it."""
        handle = getattr(proc, "_handle", None)
        if handle is None:
            return None
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        if not _kernel32.AssignProcessToJobObject(job, int(handle)):
            _kernel32.CloseHandle(job)
            return None
        return int(job)

    def _end_job(job: int) -> None:
        """End every process in the job, then close it."""
        _kernel32.TerminateJobObject(job, 1)
        _kernel32.CloseHandle(job)

else:

    def _windows_job(proc: subprocess.Popen[bytes]) -> int | None:
        """No job objects off Windows: a POSIX child gets a session of its own."""
        return None

    def _end_job(job: int) -> None:
        """Never called off Windows, where no job is made."""
