"""Atheris harness for the readers that take a parsed MCP config or hooks block apart.

The property it checks is `targets.mcp_servers`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-mcp_servers
    PYTHONPATH=. python fuzz/fuzz_mcp_servers.py /tmp/aak-fuzz-mcp_servers fuzz/corpus/mcp_servers -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.mcp_servers)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
