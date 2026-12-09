"""Atheris harness for `read_bytes_capped` and `read_text_capped`, the bounded file readers.

The property it checks is `targets.read_text_capped`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-read_text_capped
    PYTHONPATH=. python fuzz/fuzz_read_text_capped.py /tmp/aak-fuzz-read_text_capped fuzz/corpus/read_text_capped -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.read_text_capped)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
