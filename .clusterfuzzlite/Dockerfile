# The image ClusterFuzzLite builds the fuzz harnesses in (.github/workflows/
# fuzz-pr.yml and fuzz-batch.yml): OSS-Fuzz's Python builder, which carries
# Python 3.11, atheris and PyInstaller, pinned by digest. `v1` is the tag
# ClusterFuzzLite documents; read its current digest with
#   docker buildx imagetools inspect gcr.io/oss-fuzz-base/base-builder-python:v1
#
# The build context is the repository root, but BuildKit reads
# Dockerfile.dockerignore beside this file instead of the root .dockerignore,
# the product image's allow-list, so fuzz/ and build.sh reach this image and
# nowhere else.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:a7d264f69c3de7d5d82503d99e3007502c01fac2151c8e2b207d52375dd30136

COPY . $SRC/agent-audit-kit
WORKDIR $SRC/agent-audit-kit
COPY .clusterfuzzlite/build.sh $SRC/
