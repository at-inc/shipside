#!/bin/sh
# Build script of the Shipside dev demo product. The reusable builder (.github/workflows/build.yml)
# runs it from the repository root inside the image pinned in shipside.inputs.json, with the
# network disabled and SOURCE_DATE_EPOCH set to the commit time. It must be deterministic and
# may only write under examples/demo/out.
set -eu
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
version=$(cat src/VERSION)
{
  printf 'shipside demo %s\n' "$version"
  cat src/message.txt
} > out/demo.txt
# A second artifact: a digest over the sources, in sorted file order.
(cd src && LC_ALL=C find . -type f | LC_ALL=C sort | while read -r f; do printf '%s\n' "$f"; cat "$f"; done) | sha256sum | cut -d' ' -f1 > out/demo-src.sha256
