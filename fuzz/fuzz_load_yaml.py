"""Atheris harness for `load_yaml`, the bounded YAML reader.

The property it checks is `targets.load_yaml`'s docstring (fuzz/targets.py).
ClusterFuzzLite builds and runs it (.clusterfuzzlite/build.sh); to run it
locally (docs/trust/threat-model.md#fuzzing), with new inputs written to the
first directory and the committed seeds read from the second::

    pip install atheris
    mkdir -p /tmp/aak-fuzz-load_yaml
    PYTHONPATH=. python fuzz/fuzz_load_yaml.py /tmp/aak-fuzz-load_yaml fuzz/corpus/load_yaml -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import targets


def main() -> None:
    atheris.Setup(sys.argv, targets.load_yaml)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
