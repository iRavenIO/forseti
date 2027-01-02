#!/usr/bin/env bash
# Runs the proof with the real programs against Odin's development stack (odin/dev/up.sh starts it). It prints one line for
# each case, and ends with 0 only when every case of cases.txt held. A case that did not hold, or did not run, is named.
set -euo pipefail
cd "$(dirname "$0")/../.."
export GOWORK=off
cases="$(cat test/proof/cases.txt)"

go build -o bin/forseti-proof ./cmd/forseti-proof
go test -c -tags=integration,proof -o bin/proof ./internal/app
go test -c -o bin/statement ./test/proof

said="$(mktemp)"
trap 'rm -f "$said"' EXIT
bin="$PWD/bin"
ended=0
(cd test/proof && "$bin/statement") | tee "$said" || ended=1
(cd internal/app && FORSETI_BIN="$bin" "$bin/proof" -test.run '^TestProof_' -test.timeout 30m) | tee -a "$said" || ended=1

while IFS= read -r name; do
	if ! grep -qxF "case holds: $name" "$said"; then
		echo "case does not hold: $name" >&2
		ended=1
	fi
done <<<"$cases"
if [ "$ended" -ne 0 ]; then
	echo "proof: failed" >&2
	exit 1
fi
echo "proof: passed"
