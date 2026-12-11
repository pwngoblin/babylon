#!/bin/sh
# Run every fuzz target for a fixed time (default 20s each). A failing input is written to
# <package>/testdata/fuzz/<Target>/ by the Go tool: commit it as a regression test.
#   scripts/fuzz.sh        # 20s per target
#   scripts/fuzz.sh 2m     # longer
set -eu
t="${1:-20s}"
targets="
./internal/pkgver FuzzCompare
./internal/audit FuzzHostOutputParsers
./internal/audit FuzzParseDecl
./internal/audit FuzzImageArchive
./internal/native FuzzNetworkReplyParsers
./internal/engines/nmap FuzzParseXML
./internal/engines/nuclei FuzzParseLine
./internal/engines/nuclei FuzzParseTemplate
./internal/intel FuzzFeedParsers
./internal/pack FuzzParsePack
./internal/matcher FuzzVersions
./internal/netaudit FuzzParseConfig
./internal/nessusimport FuzzParseNessus
./internal/policy FuzzParseTargets
"
echo "$targets" | while read -r pkg name; do
  [ -z "$pkg" ] && continue
  echo "== $pkg $name ($t)"
  # a short minimisation: with big seeds (tar archives) the default 60 s would use the whole budget
  go test "$pkg" -run '^$' -fuzz "^${name}\$" -fuzztime "$t" -fuzzminimizetime 2s
done
