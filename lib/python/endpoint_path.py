"""Offline model of how a private workload reaches an AWS service, and what can still block it.

Covers three paths for a client in a subnet: a gateway endpoint (route to a prefix list),
an interface endpoint (private IPs from DNS), and the internet (NAT gateway or IGW).
Documented behavior used. Read on 25 December 2026 (PrivateLink guide, "Gateway endpoints"):
gateway endpoints exist for S3 and DynamoDB, add a prefix-list route to chosen route tables,
win over 0.0.0.0/0 by longest prefix, are free, and apply only to the service in the *current
Region* (traffic to another Region follows the default route, because prefix lists are regional).
Security groups and NACLs must still allow the service traffic (not modeled).
NOT re-read, so expectations to check: interface endpoints (private DNS needs DNS support and
DNS hostnames; the endpoint has its own security group; billed per hour and per GB), endpoint
policies (default policy allows everything), and the bucket-policy `aws:SourceVpce` pattern.
That pattern is the only Condition modeled, as `require_vpce`; general Conditions are NOT.
Results are SIMULATED. No AWS calls. IAM identity permissions are assumed to allow the call:
this model asks what the network and endpoint layers do, not who the caller is (see iam-eval).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import iam_eval
import vpc_path

GATEWAY_SERVICES = ('s3', 'dynamodb')
PATHS = ('gateway-endpoint', 'interface-endpoint', 'nat-internet', 'igw-internet', 'none')
OUTCOMES = ('reachable', 'no-path', 'blocked-endpoint-sg', 'blocked-endpoint-policy',
            'blocked-bucket-policy')
COST_NOTE = {  # qualitative, documented model of what is billed; no prices are stated here
    'gateway-endpoint': 'no additional charge for the endpoint itself (documented)',
    'interface-endpoint': 'billed per hour per AZ plus per GB processed (documented; check the pricing page)',
    'nat-internet': 'NAT gateway billed per hour plus per GB processed (documented; check the pricing page)',
    'igw-internet': 'no IGW charge; the client needs a public IPv4 address, which is billed (documented; verify)',
    'none': 'no path, nothing billed',
}


class ScenarioError(Exception):
    """The scenario is unusable."""


def _policy_allows(policy: dict | None, action: str, resource: str) -> tuple[bool, str]:
    """Endpoint policy: no policy means the default full-access policy."""
    if policy is None:
        return True, 'default endpoint policy allows everything'
    stmts = policy['Statement'] if isinstance(policy['Statement'], list) else [policy['Statement']]
    allowed = None
    for index, stmt in enumerate(stmts):
        if stmt.get('Principal') not in ('*', {'AWS': '*'}):
            raise ScenarioError('endpoint policy Principal must be "*" (other principals are not modeled)')
        if set(stmt) - iam_eval.STATEMENT_KEYS:
            raise ScenarioError(f'endpoint policy statement #{index + 1}: unsupported element (not modeled)')
        plain = {k: v for k, v in stmt.items() if k != 'Principal'}
        if not iam_eval._applies(plain, action, resource):
            continue
        if stmt['Effect'] == 'Deny':
            return False, f'statement #{index + 1} explicitly denies'
        allowed = allowed or f'statement #{index + 1} allows'
    return (True, allowed) if allowed else (False, 'no statement allows: implicit deny')


def resolve_path(scn: dict, client: dict, service: str, vpc: dict, other_region: bool = False) -> tuple[str, str | None, list[str]]:
    """Return (path, endpoint id or None, notes)."""
    notes: list[str] = []
    for eid, ep in scn.get('interface_endpoints', {}).items():
        if ep['service'] != service:
            continue
        if ep.get('private_dns') and vpc['dns_support'] and vpc['dns_hostnames']:
            return 'interface-endpoint', eid, ['public service name resolves to the endpoint ENI private IPs (private DNS on)']
        why = 'private DNS is off' if not ep.get('private_dns') else 'VPC DNS support or DNS hostnames is off'
        notes.append(f'{eid} exists, but {why}: the public service name resolves to public IPs (use the endpoint-specific DNS name to reach it)')
    table = scn['route_tables'][scn['subnets'][client['subnet']]['route_table']]
    gateway = [r for r in table if r['dest'] == f'pl:{service}' and r['target'] in scn.get('gateway_endpoints', {})]
    if gateway and other_region:
        notes.append('the service is in another Region: the regional prefix list does not match, so the default route is used (documented)')
    elif gateway and service in GATEWAY_SERVICES:
        notes.append(f'route {gateway[0]["dest"]} -> {gateway[0]["target"]} is more specific than 0.0.0.0/0')
        return 'gateway-endpoint', gateway[0]['target'], notes
    default = vpc_path.lookup_route([r for r in table if not r['dest'].startswith('pl:')], '203.0.113.200')
    if default is None:
        return 'none', None, notes + ['no route to the service public address']
    if default['target'].startswith('nat-'):
        return 'nat-internet', None, notes + [f'0.0.0.0/0 -> {default["target"]}: traffic leaves through the NAT gateway to the public service endpoint']
    if default['target'].startswith('igw-') and client.get('public_ip'):
        return 'igw-internet', None, notes + ['0.0.0.0/0 -> IGW and the client has a public IPv4 address']
    return 'none', None, notes + [f'0.0.0.0/0 -> {default["target"]} does not give this client a usable path']


def evaluate(scn: dict, exp: dict) -> dict[str, Any]:
    client = scn['clients'][exp['client']]
    vpc = {**scn['vpc'], **exp.get('vpc_override', {})}
    service, action, resource = exp['service'], exp['action'], exp['resource']
    bucket = scn.get('buckets', {}).get(exp.get('bucket', ''))
    path, eid, notes = resolve_path(scn, client, service, vpc, bool(bucket) and bucket['region'] != scn['vpc']['region'])
    result = {'path': path, 'endpoint': eid, 'notes': notes, 'cost_note': COST_NOTE[path]}
    if path == 'none':
        return {**result, 'outcome': 'no-path'}
    if path == 'interface-endpoint':
        ep = scn['interface_endpoints'][eid]
        sg = scn['security_groups'][ep['security_group']]
        ok = any(r['port'] == 443 and vpc_path._ip(client['ip']) in vpc_path._net(r['cidr']) for r in sg['inbound'])
        notes.append(f'endpoint security group {ep["security_group"]}: ' + ('allows 443 from the client' if ok else 'no inbound 443 rule matches the client'))
        if not ok:
            return {**result, 'outcome': 'blocked-endpoint-sg'}
    if eid:
        ep = scn.get('gateway_endpoints', {}).get(eid) or scn['interface_endpoints'][eid]
        name = ep.get('policy')
        ok, why = _policy_allows(scn['policies'][name] if name else None, action, resource)
        notes.append(f'endpoint policy ({name or "default"}): {why}')
        if not ok:
            return {**result, 'outcome': 'blocked-endpoint-policy'}
    if bucket:
        required = bucket.get('require_vpce')
        if required and required != eid:
            notes.append(f'bucket policy denies requests that do not arrive through {required} (aws:SourceVpce pattern)')
            return {**result, 'outcome': 'blocked-bucket-policy'}
    return {**result, 'outcome': 'reachable'}


def validate(scn: dict) -> None:
    for key in ('vpc', 'subnets', 'route_tables', 'clients', 'experiments'):
        if key not in scn:
            raise ScenarioError(f'scenario lacks {key!r}')
    scn.setdefault('policies', {})
    scn.setdefault('security_groups', {})
    for eid, ep in scn.get('gateway_endpoints', {}).items():
        if ep['service'] not in GATEWAY_SERVICES:
            raise ScenarioError(f'{eid}: gateway endpoints exist only for {GATEWAY_SERVICES}, not {ep["service"]!r}')
    for exp in scn['experiments']:
        if exp.get('expect_outcome') not in OUTCOMES or exp.get('expect_path') not in PATHS:
            raise ScenarioError(f'experiment {exp.get("id")!r}: expect_outcome/expect_path invalid')
        if exp.get('client') not in scn['clients']:
            raise ScenarioError(f'experiment {exp.get("id")!r}: unknown client {exp.get("client")!r}')


def run_scenario(scn: dict) -> list[dict[str, Any]]:
    validate(scn)
    out = []
    for exp in scn['experiments']:
        r = evaluate(scn, exp)
        out.append({'id': exp['id'], 'question': exp['question'], 'request': f'{exp["client"]} {exp["action"]} {exp["resource"]}',
                    'expect': f'{exp["expect_path"]} / {exp["expect_outcome"]}', 'why': exp.get('why', ''), **r,
                    'matches_expectation': (r['path'], r['outcome']) == (exp['expect_path'], exp['expect_outcome'])})
    return out


def format_report(scn: dict, results: list[dict[str, Any]]) -> str:
    lines = [f'Scenario: {scn.get("name", "?")}', 'Evidence class: SIMULATED (offline model of documented behavior; not observed in AWS)', '']
    for r in results:
        lines += [f'[{r["id"]}] {r["question"]}', f'  request: {r["request"]}',
                  f'  expected: {r["expect"]}   simulated: {r["path"]} / {r["outcome"]}   {"MATCH" if r["matches_expectation"] else "MISMATCH"}']
        lines += [f'    note: {n}' for n in r['notes']] + [f'    cost: {r["cost_note"]}']
        if r['why']:
            lines.append(f'  why: {r["why"]}')
        lines.append('')
    lines.append(f'Experiments: {len(results)}  mismatches with stated expectation: {sum(not r["matches_expectation"] for r in results)}')
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline VPC endpoint path model. Never contacts AWS.')
    parser.add_argument('scenario', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        scn = json.loads(args.scenario.read_text(encoding='utf-8'))
        results = run_scenario(scn)
    except (OSError, ValueError) as exc:
        print(f'ERROR: cannot read {args.scenario}: {exc}', file=sys.stderr)
        return 2
    except (ScenarioError, iam_eval.ScenarioError, vpc_path.ScenarioError, KeyError) as exc:
        print(f'ERROR: {exc!r}' if isinstance(exc, KeyError) else f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2) if args.json else format_report(scn, results))
    return 0 if all(r['matches_expectation'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
