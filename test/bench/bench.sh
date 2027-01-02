#!/usr/bin/env bash
# Measures what Forseti costs on this machine, and prints one line for each thing measured, as a part of docs/measurements.md.
# With the word library it measures only what a place does by itself. Else it needs Odin's development stack.
set -euo pipefail
cd "$(dirname "$0")/../.."
export GOWORK=off

if [ "$(uname)" = Darwin ]; then
	cores="$(sysctl -n hw.ncpu)" memory="$(($(sysctl -n hw.memsize) >> 30))"
	system="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
else
	cores="$(nproc)" memory="$(($(awk '/MemTotal/ { print $2 }' /proc/meminfo) >> 20))"
	system="$(. /etc/os-release && echo "$PRETTY_NAME")"
fi
echo "- **Machine:** $system, $cores cores, $memory GiB of memory"
echo "- **Commit:** $(git rev-parse HEAD), $(go env GOVERSION)"
echo "- **Date:** $(date -u +%F)"
echo
echo "| What | Assumed | Middle, or the number | 95 of 100, or the most |"
echo "|---|---|---|---|"

said="$(mktemp)"
trap 'rm -f "$said"' EXIT
rows() {
	if ! "$@" >"$said" 2>&1; then
		grep '^| ' "$said" || true
		# The lines that begin with a brace are the log of the service.
		grep -v '^{' "$said" | tail -n 60 >&2
		exit 1
	fi
	grep '^| ' "$said"
	grep 'one of the refusals' "$said" >&2 || true
}
rows go test -count=1 -tags=bench -run '^TestBench_' -v ./test/bench
if [ "${1:-}" != library ]; then
	rows go test -count=1 -timeout 30m -tags=integration,bench -run '^TestBench_' -v ./internal/app
fi
