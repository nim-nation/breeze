#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
for t in tests/test_*.nim; do
  echo "== $t"
  "$nimony" c -r "$t"
done
for ex in examples/*.nim; do
  [ -f "$ex" ] || continue
  echo "== $ex"
  "$nimony" c "$ex"
done
# Layering: ci/check.sh (check job).
# Deps resolve via nimony.paths (pnak fetch fills deps/).
