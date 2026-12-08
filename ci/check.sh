#!/bin/sh
# Check stage: the OAuth layering invariant (compile probe + depfile audit).
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
"$root/ci/check_oauth_layering.sh"
