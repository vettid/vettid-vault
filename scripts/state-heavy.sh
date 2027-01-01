#!/usr/bin/env bash
# Runs the state's long single-vault simulations without -race: every test
# that calls heavyState, or HeavyState from package vault_test (they are
# skipped under -race). Fails unless each one of them ran and passed, so
# that none is lost without a word.
set -euo pipefail
cd "$(dirname "$0")/.."

# The list first, so that awk's own failure stops the script.
list=$(awk 'FNR == 1 { name = "" }
	/^func / { name = ""; if ($0 ~ /^func Test[A-Za-z0-9_]*\(/) { name = $2; sub(/\(.*/, "", name) } }
	/[hH]eavyState\(/ && !/^func [hH]eavyState\(/ {
		if (name == "") { print "state-heavy: heavyState or HeavyState called outside a Test function in " FILENAME > "/dev/stderr"; exit 2 }
		print name
	}' vault/*_test.go | sort -u)
mapfile -t names <<<"$list"
[ -n "$list" ] || names=()
if [ "${#names[@]}" -eq 0 ]; then
	echo "state-heavy: no test calls heavyState" >&2
	exit 1
fi
re="^($(IFS='|'; echo "${names[*]}"))\$"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -count=1 -timeout 30m -run "$re" -v ./vault/ | tee "$log"
fail=0
for n in "${names[@]}"; do
	if ! grep -q "^--- PASS: $n " "$log"; then
		echo "state-heavy: $n did not run and pass" >&2
		fail=1
	fi
done
exit "$fail"
