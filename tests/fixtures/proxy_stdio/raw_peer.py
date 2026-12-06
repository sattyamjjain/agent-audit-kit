"""A byte-level stdio peer for the `aak proxy --stdio` tests (tests/test_proxy_stdio.py).

Run as `[sys.executable, raw_peer.py, ...]`. It speaks no protocol: it copies
what it reads and writes what it is told to, so a test can compare bytes.

  --record PATH     write every byte read from stdin to PATH, as read
  --emit PATH       write PATH's bytes to stdout, in the piece sizes `--pieces`
                    gives (comma-separated; the rest in one piece), flushing and
                    pausing `--pause` seconds after each piece
  --flood           write lines to stdout until a write fails, then exit 3
  --exit-code N     exit with N once stdin ends (and emitting is done)
  --die-by NAME     end by signal NAME (e.g. SIGTERM) once stdin ends
  --ignore-eof      keep running after stdin ends
  --ignore-term     ignore SIGTERM
  --signals PATH    append the name of each SIGINT, SIGHUP, SIGQUIT, SIGUSR1 or
                    SIGUSR2 received to PATH, one per line
  --spawn-grandchild / --spawn-detached
                    start a long sleep in this process group / in a session of its own
  --pid-file PATH   record this pid and any child's, once the handlers above are set
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from types import FrameType


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", default="")
    parser.add_argument("--emit", default="")
    parser.add_argument("--pieces", default="")
    parser.add_argument("--pause", type=float, default=0.05)
    parser.add_argument("--flood", action="store_true")
    parser.add_argument("--exit-code", type=int, default=0)
    parser.add_argument("--die-by", default="")
    parser.add_argument("--ignore-eof", action="store_true")
    parser.add_argument("--ignore-term", action="store_true")
    parser.add_argument("--signals", default="")
    parser.add_argument("--spawn-grandchild", action="store_true")
    parser.add_argument("--spawn-detached", action="store_true")
    parser.add_argument("--pid-file", default="")
    return parser.parse_args(argv)


def _sleeper(detached: bool) -> int:
    child = subprocess.Popen(  # a long sleep, in this group or (detached) in a session of its own
        [sys.executable, "-c", "import time; time.sleep(120)"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=detached,
    )
    return child.pid


def _emit(path: str, pieces: str, pause: float) -> None:
    with open(path, "rb") as handle:
        data = handle.read()
    out = sys.stdout.buffer
    start = 0
    for size in (int(p) for p in pieces.split(",") if p):
        out.write(data[start:start + size])
        out.flush()
        start += size
        time.sleep(pause)
    out.write(data[start:])
    out.flush()


def _flood() -> None:
    line = b"x" * 1000 + b"\n"
    try:
        while True:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    except OSError:
        os._exit(3)


def _note_signal(path: str) -> Callable[[int, FrameType | None], None]:
    def handler(signum: int, _frame: FrameType | None) -> None:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(signal.Signals(signum).name + "\n")
    return handler


def main(argv: list[str]) -> int:
    options = parse(argv)
    if options.ignore_term:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if options.signals:
        for name in ("SIGINT", "SIGHUP", "SIGQUIT", "SIGUSR1", "SIGUSR2"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), _note_signal(options.signals))
    pids = [os.getpid()]
    if options.spawn_grandchild:
        pids.append(_sleeper(detached=False))
    if options.spawn_detached:
        pids.append(_sleeper(detached=True))
    if options.pid_file:
        with open(options.pid_file + ".tmp", "w", encoding="utf-8") as handle:
            handle.write(" ".join(str(p) for p in pids))
        os.replace(options.pid_file + ".tmp", options.pid_file)
    if options.flood:
        _flood()
    emitter = None
    if options.emit:
        emitter = threading.Thread(target=_emit, args=(options.emit, options.pieces, options.pause))
        emitter.start()
    record = open(options.record, "wb") if options.record else None
    while True:
        chunk = os.read(0, 65536)
        if not chunk:
            break
        if record is not None:
            record.write(chunk)
            record.flush()
    if record is not None:
        record.close()
    if emitter is not None:
        emitter.join()
    while options.ignore_eof:
        time.sleep(0.2)
    if options.die_by:
        signum = getattr(signal, options.die_by)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
        time.sleep(5)
    return options.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
