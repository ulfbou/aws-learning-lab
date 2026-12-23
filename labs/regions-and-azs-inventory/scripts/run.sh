#!/usr/bin/env bash
# regions-and-azs-inventory: read-only inventory of Regions, Availability Zones and Local Zones.
# Run from Git Bash:  bash labs/regions-and-azs-inventory/scripts/run.sh
# Every AWS API call uses eu-north-1. No account data is stored in this repository.
set -uo pipefail

REGION='eu-north-1'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$HERE/../../.." && pwd -P)"
CONFIG="${AWS_LAB_CONFIG:-$ROOT/.local/aws-lab.env}"

die() { printf 'BLOCKED: %s\n' "$*" >&2; exit 1; }
cfg() { sed -n "s/^$1=//p" "$CONFIG" | head -n 1 | tr -d '\r'; }

# 1. Local context (untracked file, no credentials).
[[ -f "$CONFIG" ]] || die "missing local config: $CONFIG (see README, Account context)"
ACCOUNT="$(cfg AWS_LAB_EXPECTED_ACCOUNT)"
PROFILE="$(cfg AWS_LAB_PROFILE)"
CFG_REGION="$(cfg AWS_LAB_REGION)"
[[ "$ACCOUNT" =~ ^[0-9]{12}$ ]] || die "AWS_LAB_EXPECTED_ACCOUNT must be a 12-digit account id"
[[ -n "$PROFILE" ]] || die "AWS_LAB_PROFILE is empty"
[[ "$CFG_REGION" == "$REGION" ]] || die "AWS_LAB_REGION must be $REGION for this lab"

# 2. Credential conflicts: environment credentials can override or confuse the SSO profile.
conflicts=()
for v in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN; do
  [[ -n "${!v:-}" ]] && conflicts+=("$v")
done
[[ -n "${AWS_PROFILE:-}" && "$AWS_PROFILE" != "$PROFILE" ]] && conflicts+=(AWS_PROFILE)
(( ${#conflicts[@]} == 0 )) || die "set in this shell: ${conflicts[*]}. Run: unset ${conflicts[*]}"
command -v aws >/dev/null 2>&1 || die "aws CLI not found on PATH"

# 3. Evidence workspace outside the repository.
BASE="${COLLAB_DOWNLOAD:-$ROOT/../.dx}"
mkdir -p "$BASE" || die "cannot create $BASE"
BASE="$(cd "$BASE" && pwd -P)"
RUN="$BASE/regions-and-azs-inventory-$(date -u +%Y%m%dT%H%M%SZ)-$$"
case "$RUN/" in "$ROOT"/*) die "evidence directory must be outside the repository: $RUN" ;; esac
mkdir "$RUN" || die "cannot create $RUN"
cd "$RUN" || die "cannot enter $RUN"

{
  printf 'Lab: regions-and-azs-inventory\nStarted (UTC): %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'Profile: %s\nAPI Region: %s\nMutation: read-only\n' "$PROFILE" "$REGION"
  printf 'AWS CLI: %s\n\nCalls:\n' "$(aws --version 2>&1 | head -n 1)"
} > report.txt
printf 'Evidence directory: %s\n' "$RUN"

# One call = three files: NAME.stdout.json, NAME.stderr.txt, NAME.exit.txt.
call() {
  local name="$1"; shift
  aws "$@" --profile "$PROFILE" --region "$REGION" --no-cli-pager --output json \
    > "$name.stdout.json" 2> "$name.stderr.txt"
  local rc=$?
  printf '%s\n' "$rc" > "$name.exit.txt"
  printf '  %-16s exit=%s\n' "$name" "$rc" | tee -a report.txt
  return 0
}

# 4. Identity gate: nothing else runs unless the expected account answers.
call identity sts get-caller-identity
if [[ "$(cat identity.exit.txt)" != 0 ]]; then
  printf '\nBLOCKED: identity check failed. If the SSO session expired: aws sso login --profile %s\n' "$PROFILE" | tee -a report.txt
  exit 1
fi
ACTUAL="$(sed -n 's/.*"Account": *"\([0-9]*\)".*/\1/p' identity.stdout.json | head -n 1)"
if [[ "$ACTUAL" != "$ACCOUNT" ]]; then
  printf '\nBLOCKED: account mismatch (actual ends with ...%s). No inventory calls made.\n' "${ACTUAL: -4}" | tee -a report.txt
  exit 1
fi
printf 'Expected account verified: yes\n' | tee -a report.txt

call regions-all     ec2 describe-regions --all-regions
call regions-enabled ec2 describe-regions
call azs             ec2 describe-availability-zones --all-availability-zones

PY=''
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys' >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -z "$PY" ]]; then
  printf '\nSummary skipped: no working Python. Raw files are saved above.\n' | tee -a report.txt
  exit 0
fi

"$PY" - >> report.txt 2> summary.stderr.txt <<'PY'
import json
from pathlib import Path

def load(name):
    if Path(name + '.exit.txt').read_text().strip() != '0':
        print(name + ': NOT VERIFIED (call failed, see ' + name + '.stderr.txt)')
        return None
    try:
        return json.loads(Path(name + '.stdout.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        print(name + ': NOT VERIFIED (unreadable response: ' + str(exc) + ')')
        return None

print('\nObservations (successful calls only)')
for name, label in (('regions-all', 'describe-regions --all-regions'), ('regions-enabled', 'describe-regions (enabled only)')):
    data = load(name)
    if data is None:
        continue
    regions = data.get('Regions', [])
    print('\n' + label + ': ' + str(len(regions)) + ' Regions')
    by_status = {}
    for r in regions:
        by_status.setdefault(r.get('OptInStatus', '<missing>'), []).append(r.get('RegionName', '<missing>'))
    for status in sorted(by_status):
        print('  ' + status + ' (' + str(len(by_status[status])) + '): ' + ', '.join(sorted(by_status[status])))

data = load('azs')
if data is not None:
    zones = data.get('AvailabilityZones', [])
    print('\ndescribe-availability-zones --all-availability-zones: ' + str(len(zones)) + ' zones')
    for t in sorted({z.get('ZoneType', '<missing>') for z in zones}):
        print('  ZoneType ' + t + ': ' + str(sum(z.get('ZoneType', '<missing>') == t for z in zones)))
    keys = ('ZoneName', 'ZoneId', 'ZoneType', 'GroupName', 'NetworkBorderGroup', 'ParentZoneName', 'State', 'OptInStatus')
    print('  ' + ' | '.join(keys))
    for z in zones:
        print('  ' + ' | '.join(str(z.get(k, '-')) for k in keys))

print('\nEvidence limits')
print('- Zone names map to physical zones per account; one account cannot verify the mapping. ZoneId is the stable identifier (documented, not verified here).')
print('- A denied call is evidence of an access restriction, not of a missing Region or zone.')
print('- No resources were created or changed. Costs are not measured by this script.')
PY

printf '\nFinished. Report: %s/report.txt\n' "$RUN"
tail -n 40 report.txt
