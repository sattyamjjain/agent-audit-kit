#!/bin/bash -eu
# Builds every atheris harness under fuzz/ for ClusterFuzzLite, in the image
# .clusterfuzzlite/Dockerfile makes, from the source copied to $SRC/agent-audit-kit.
#
# The package is installed first so PyInstaller bundles it with each harness.
# `compile_python_fuzzer` (OSS-Fuzz) packs a harness and every module it imports
# into one executable under $OUT, plus a wrapper that preloads the sanitizer;
# --collect-data bundles agent_audit_kit/data/, which no target reads today, so
# a code path that starts reading it fails as it would in a scan, not on a
# missing file. Each harness's seeds, from fuzz/corpus/<target>/, ship beside it
# as <harness>_seed_corpus.zip, the name libFuzzer's runner looks for.

pip3 install .

for harness in fuzz/fuzz_*.py; do
  name=$(basename "$harness" .py)
  compile_python_fuzzer "$harness" --collect-data agent_audit_kit
  (cd "fuzz/corpus/${name#fuzz_}" && zip -q -r "$OUT/${name}_seed_corpus.zip" .)
done
