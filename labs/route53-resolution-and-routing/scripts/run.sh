#!/usr/bin/env bash
# route53-resolution-and-routing: offline run of every scenario. No AWS calls, no credentials.
# Run from Git Bash:  bash labs/route53-resolution-and-routing/scripts/run.sh
# Evidence goes outside the repository: $COLLAB_DOWNLOAD, otherwise ../.dx next to the repository.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
LAB="$(cd "$HERE/.." && pwd -P)"
ROOT="$(cd "$LAB/../.." && pwd -P)"
die() { printf 'BLOCKED: %s\n' "$*" >&2; exit 1; }

PY=''
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys' >/dev/null 2>&1; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || die "no working Python on PATH"

BASE="${COLLAB_DOWNLOAD:-$ROOT/../.dx}"
mkdir -p "$BASE" || die "cannot create $BASE"
BASE="$(cd "$BASE" && pwd -P)"
RUN="$BASE/route53-resolution-and-routing-$(date -u +%Y%m%dT%H%M%SZ)-$$"
case "$RUN/" in "$ROOT"/*) die "evidence directory must be outside the repository: $RUN" ;; esac
mkdir "$RUN" || die "cannot create $RUN"

status=0
run_one() {
  local label="$1"; shift
  "$PY" "$ROOT/bin/$1" "${@:2}" > "$RUN/$label.stdout.txt" 2> "$RUN/$label.stderr.txt"
  local rc=$?
  printf '%s\n' "$rc" > "$RUN/$label.exit.txt"
  printf '%-24s exit=%s (0 = every simulated outcome matched the stated expectation)\n' "$label" "$rc"
  (( rc == 0 )) || status=1
}
run_one resolution-and-routing dns-eval "$LAB/scenarios/resolution-and-routing.json"
printf 'Evidence directory: %s\n' "$RUN"
exit $status
