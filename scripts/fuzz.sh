#!/usr/bin/env bash
# Runs each fuzz target in turn. FUZZTIME is the time for one target.
# An input that fails is written to testdata/fuzz/ beside the test; commit it with the fix.
set -uo pipefail
cd "$(dirname "$0")/.." || exit

status=0
while IFS=: read -r file declaration; do
	target=${declaration#func }
	echo "== $target (${file%/*})"
	go test -run='^$' -fuzz="^$target\$" -fuzztime="${FUZZTIME:-60s}" "${file%/*}" || status=1
done < <(grep -rHoE '^func Fuzz[A-Za-z0-9_]*' --include='*_test.go' .)
exit $status
