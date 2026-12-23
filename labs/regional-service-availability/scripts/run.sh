#!/usr/bin/env bash
# regional-service-availability: compare which AWS services are listed per Region.
# Source: the data file behind the "AWS Services by Region" page. This script makes NO AWS API calls.
# Run from Git Bash:  bash labs/regional-service-availability/scripts/run.sh
# Optional: COMPARE_REGION=eu-central-1 bash labs/regional-service-availability/scripts/run.sh
set -uo pipefail

REGION_A='eu-north-1'
REGION_B="${COMPARE_REGION:-eu-west-1}"
URL='https://api.regional-table.region-services.aws.a2z.com/index.json'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$HERE/../../.." && pwd -P)"

die() { printf 'BLOCKED: %s\n' "$*" >&2; exit 1; }

[[ "$REGION_B" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || die "COMPARE_REGION is not a Region identifier"
[[ "$REGION_B" != "$REGION_A" ]] || die "COMPARE_REGION must differ from $REGION_A"
command -v curl >/dev/null 2>&1 || die "curl not found on PATH"

BASE="${COLLAB_DOWNLOAD:-$ROOT/../.dx}"
mkdir -p "$BASE" || die "cannot create $BASE"
BASE="$(cd "$BASE" && pwd -P)"
RUN="$BASE/regional-service-availability-$(date -u +%Y%m%dT%H%M%SZ)-$$"
case "$RUN/" in "$ROOT"/*) die "evidence directory must be outside the repository: $RUN" ;; esac
mkdir "$RUN" || die "cannot create $RUN"
cd "$RUN" || die "cannot enter $RUN"

{
  printf 'Lab: regional-service-availability\nStarted (UTC): %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'Compared Regions: %s vs %s\nSource: %s\n' "$REGION_A" "$REGION_B" "$URL"
  printf 'AWS API calls made by this script: none\n\n'
} > report.txt
printf 'Evidence directory: %s\n' "$RUN"

curl --fail --silent --show-error --location --max-time 120 \
  --output regional-table.json \
  --write-out 'http=%{http_code} bytes=%{size_download}\n' \
  "$URL" > download.stdout.txt 2> download.stderr.txt
rc=$?
printf '%s\n' "$rc" > download.exit.txt
printf 'download: exit=%s %s\n' "$rc" "$(cat download.stdout.txt)" | tee -a report.txt
if (( rc != 0 )); then
  printf '\nNOT VERIFIED: download failed, see download.stderr.txt\n' | tee -a report.txt
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  printf 'sha256: %s\n' "$(sha256sum regional-table.json | cut -d' ' -f1)" | tee -a report.txt
fi

PY=''
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys' >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -z "$PY" ]]; then
  printf '\nAnalysis skipped: no working Python. Raw file is saved.\n' | tee -a report.txt
  exit 0
fi

"$PY" - "$REGION_A" "$REGION_B" >> report.txt 2> analysis.stderr.txt <<'PY'
import json
import sys
from pathlib import Path

region_a, region_b = sys.argv[1], sys.argv[2]
CAP = 60
PATTERNS = ['Simple Storage', 'Elastic Compute', 'Lambda', 'DynamoDB', 'Relational Database',
            'CloudFront', 'Route 53', 'Organizations', 'Identity and Access', 'Elastic Load Balancing',
            'Auto Scaling', 'CloudFormation', 'Systems Manager']

def stop(msg):
    print('\nNOT VERIFIED: ' + msg)
    sys.exit(0)

try:
    data = json.loads(Path('regional-table.json').read_text(encoding='utf-8'))
except (OSError, ValueError) as exc:
    stop('file is not readable JSON (' + str(exc) + ')')
rows = data.get('prices') if isinstance(data, dict) else None
if not isinstance(rows, list) or not rows:
    stop('expected a non-empty "prices" list; the file format may have changed')

pairs, unreadable = set(), 0
for row in rows:
    attrs = row.get('attributes') if isinstance(row, dict) else None
    region = attrs.get('aws:region') if isinstance(attrs, dict) else None
    service = attrs.get('aws:serviceName') if isinstance(attrs, dict) else None
    if isinstance(region, str) and isinstance(service, str):
        pairs.add((region, service))
    else:
        unreadable += 1

meta = data.get('metadata', {}) if isinstance(data.get('metadata'), dict) else {}
print('\nFile metadata')
for key in ('source:version', 'format:version', 'disclaimer'):
    print('  ' + key + ': ' + str(meta.get(key, '<missing>')))
regions = sorted({r for r, _ in pairs})
services = sorted({s for _, s in pairs})
print('\nStructure: ' + str(len(rows)) + ' rows, ' + str(len(pairs)) + ' distinct (Region, service) pairs, '
      + str(len(regions)) + ' Regions, ' + str(len(services)) + ' service names, ' + str(unreadable) + ' unreadable rows')

by_region = {r: {s for rr, s in pairs if rr == r} for r in (region_a, region_b)}
for r in (region_a, region_b):
    if not by_region[r]:
        stop(r + ' has no entries. Regions present in the file: ' + ', '.join(regions))

a, b = by_region[region_a], by_region[region_b]
print('\nServices listed: ' + region_a + '=' + str(len(a)) + ', ' + region_b + '=' + str(len(b)) + ', both=' + str(len(a & b)))
for label, only, region in ((region_a + ' only', sorted(a - b), region_a), (region_b + ' only', sorted(b - a), region_b)):
    Path('only-' + region + '.txt').write_text('\n'.join(only) + '\n', encoding='utf-8')
    print('\nListed in ' + label + ' (' + str(len(only)) + '):')
    for s in only[:CAP]:
        print('  ' + s)
    if len(only) > CAP:
        print('  ... ' + str(len(only) - CAP) + ' more in only-' + region + '.txt')

print('\nCourse-relevant services (substring match on service name)')
print('  pattern -> matched name: ' + region_a + ' / ' + region_b)
for p in PATTERNS:
    names = sorted(s for s in services if p.lower() in s.lower())
    if not names:
        print('  ' + p + ' -> no matching name in file')
    for n in names[:8]:
        print('  ' + p + ' -> ' + n + ': ' + ('yes' if n in a else 'no') + ' / ' + ('yes' if n in b else 'no'))

print('\nEvidence limits')
print('- The file lists services per Region. It does not describe features, quotas, prices or permissions.')
print('- The file states it is intended for use on aws.amazon.com only; accuracy and availability are not guaranteed by AWS.')
print('- Global services may be listed per Region, once, or not at all. Check names before drawing conclusions.')
print('- Spot-check at least three results against the official service documentation before relying on them.')
PY

printf '\nFinished. Report: %s/report.txt\n' "$RUN"
tail -n 60 report.txt
