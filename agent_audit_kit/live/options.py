"""What the `--live*` options ask for, kept apart from the transports so the CLI
imports no network or process code until `--live` is given."""

from __future__ import annotations

from dataclasses import dataclass

#: Seconds one server gets by default, from its start to its last list.
DEFAULT_TIMEOUT = 20


@dataclass(frozen=True)
class LiveOptions:
    """`--yes`, `--live-server`, `--live-timeout`, `--live-env`, `--live-allow-private`,
    `--live-out` and `-v`, as `commands/_live_options.live_settings` reads them."""

    yes: bool = False
    servers: tuple[str, ...] = ()
    timeout: int = DEFAULT_TIMEOUT
    env_names: tuple[str, ...] = ()
    allow_private: bool = False
    out: str | None = None
    verbose: bool = False
