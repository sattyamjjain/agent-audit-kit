"""Atheris harness for `parse_python` and its nesting screen.

The property it checks is `targets.parse_python`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-parse_python
    PYTHONPATH=. python fuzz/fuzz_parse_python.py /tmp/aak-fuzz-parse_python fuzz/corpus/parse_python -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.parse_python)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
