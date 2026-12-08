#!/bin/sh
# breeze/oauth and breeze/oauth_routes must stay consumer-agnostic: the only
# module allowed to import breeze/auth is breeze/oauth/oath_consumer.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/breeze-oauth-layering.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/probe.nim" <<'PROBE'
import breeze/oauth
import breeze/oauth_routes

proc probe() {.raises.} =
  discard
PROBE

cd "$root"
"$nimony" c --depfile:"$tmp/dep.nif" \
  -p:src -p:deps/vessel/src -p:deps/stratus/src -p:deps/tide/src \
  -p:deps/anchor/src -p:deps/sigil/src -p:deps/aegis/src -p:deps/oath/src \
  -p:deps/jot/src -p:deps/glyph/src "$tmp/probe.nim" >/dev/null 2>&1

if grep -Eq 'breeze/auth|helm' "$tmp/dep.nif"; then
  echo "breeze-oauth-layering: FAIL (reaches breeze/auth or helm)"
  grep -E 'breeze/auth|helm' "$tmp/dep.nif" | head -20
  exit 1
fi

echo "breeze-oauth-layering: ok"