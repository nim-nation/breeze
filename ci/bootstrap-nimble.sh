#!/bin/sh
# Render <pkg>.nimk into <pkg>.nimble without a built nimk.
#
# `nimk nimble` is authoritative; this is the chicken-and-egg bootstrap for CI
# and release jobs, where pnak must fetch `lattice` before nimk exists.
# ci/check.sh proves this script and `nimk nimble` produce the same bytes.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

for m in ./*.nimk; do
  [ -f "$m" ] || continue
  base=${m#./}
  out=${base%.nimk}.nimble
  pkg=${base%.nimk}
  {
    echo "# Generated from $base by nimk. Do not edit; run \`nimk nimble\` to refresh."
    # Same text rules as renderNimbleText: only the two exact boilerplate
    # comments and top-level name/compiler keys are dropped, CRLF is
    # normalized, and the file ends with exactly one newline.
    awk -v source="$base" -v nimble="$pkg.nimble" '
      {
        sub(/\r$/, "")
        line = $0
        drop = (line == "# " source ": manifest intent." ||
                line == "# nimk renders " nimble " on the fly for pnak; `nimk nimble` writes it next to this file.")
        for (k = 1; k <= 2; k++) {
          key = (k == 1 ? "name" : "compiler")
          if (index(line, key) == 1) {
            rest = substr(line, length(key) + 1)
            sub(/^[ \t]+/, "", rest)
            if (substr(rest, 1, 1) == "=" || substr(rest, 1, 1) == ":") {
              drop = 1
            }
          }
        }
        if (!drop) {
          kept[++n] = line
        }
      }
      END {
        last = n
        while (last > 0 && kept[last] == "") last--
        for (i = 1; i <= last; i++) print kept[i]
      }
    ' "$m"
  } > "$out"
  echo "rendered $out"
done