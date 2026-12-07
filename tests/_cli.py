"""A CliRunner that keeps stderr apart on every Click the suite runs on.

Click 8.2 always captures stderr separately and dropped `mix_stderr`; Click 8.1,
the newest on the Python 3.9 leg, mixes it into `output` unless told not to and
raises on `result.stderr`. Tests that read `result.stderr` build their runner here.
"""

from __future__ import annotations

from click.testing import CliRunner


def split_runner() -> CliRunner:
    """A CliRunner whose `stdout` holds stdout alone and whose `stderr` is readable."""
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()
