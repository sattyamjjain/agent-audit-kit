"""Atheris harness for `loads_json`, the refusing JSON reader.

The property it checks is `targets.loads_json`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-loads_json
    PYTHONPATH=. python fuzz/fuzz_loads_json.py /tmp/aak-fuzz-loads_json fuzz/corpus/loads_json -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.loads_json)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
