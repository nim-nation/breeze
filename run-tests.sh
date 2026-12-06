#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
for t in tests/test_*.nim; do
  echo "== $t"
  "$nimony" c -r -p:../vessel/src -p:../stratus/src -p:../siphon/src -p:../tide/src -p:../anchor/src -p:../helm/src -p:../sigil/src -p:../aegis/src -p:../oath/src -p:../glyph/src "$t"
done
