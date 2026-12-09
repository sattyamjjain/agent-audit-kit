"""Atheris harness for `strip_jsonc` and `loads_jsonc`, the JSONC reader of MCP client configs.

The property it checks is `targets.loads_jsonc`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-loads_jsonc
    PYTHONPATH=. python fuzz/fuzz_loads_jsonc.py /tmp/aak-fuzz-loads_jsonc fuzz/corpus/loads_jsonc -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.loads_jsonc)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
