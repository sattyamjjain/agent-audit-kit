"""Atheris harness for the MCP config scanner end to end, over every client dialect and `.mcpb` bundles.

The property it checks is `targets.mcp_config_scan`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-mcp_config_scan
    PYTHONPATH=. python fuzz/fuzz_mcp_config_scan.py /tmp/aak-fuzz-mcp_config_scan fuzz/corpus/mcp_config_scan -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.mcp_config_scan)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
