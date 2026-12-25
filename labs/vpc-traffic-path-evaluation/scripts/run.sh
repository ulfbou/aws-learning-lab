#!/usr/bin/env bash
# vpc-traffic-path-evaluation: offline run of every scenario. No AWS calls, no credentials.
# Run from Git Bash:  bash labs/vpc-traffic-path-evaluation/scripts/run.sh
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
RUN="$BASE/vpc-traffic-path-evaluation-$(date -u +%Y%m%dT%H%M%SZ)-$$"
case "$RUN/" in "$ROOT"/*) die "evidence directory must be outside the repository: $RUN" ;; esac
mkdir "$RUN" || die "cannot create $RUN"

status=0
for scenario in "$LAB"/scenarios/*.json; do
  name="$(basename "$scenario" .json)"
  "$PY" "$ROOT/bin/vpc-path" run "$scenario" > "$RUN/$name.stdout.txt" 2> "$RUN/$name.stderr.txt"
  rc=$?
  printf '%s\n' "$rc" > "$RUN/$name.exit.txt"
  printf '%-18s exit=%s (0 = every simulated outcome matched the stated expectation)\n' "$name" "$rc"
  (( rc == 0 )) || status=1
done
printf 'Evidence directory: %s\n' "$RUN"
exit $status
