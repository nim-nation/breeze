#!/bin/sh
# Release build for the build job: flat examples + the auth demo app.
# BUILD_OUT is the artifact directory set by the build job in .github/workflows/ci.yml; it defaults to bin/ for a local run.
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
