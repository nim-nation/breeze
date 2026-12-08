#!/bin/sh
# Release build for the build job: flat examples + the auth demo app.
# BUILD_OUT is set by nimony-ci (artifact dir); defaults to bin/ locally.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
out=${BUILD_OUT:-bin}
mkdir -p "$out"
cd "$root"
for f in examples/*.nim examples/auth/main.nim; do
  [ -f "$f" ] || continue
  name=$(basename "$f" .nim)
  echo "== $f"
  "$nimony" c -d:release -o:"$out/$name" "$f"
done
