"""Offline model of Route 53 answers: record rules, routing policies and public/private views.

Documented behavior used (Route 53 Developer Guide, pages "Supported DNS record types" and
"Considerations when working with a private hosted zone", read 25 December 2026):
- A CNAME cannot exist at the zone apex, and a name with a CNAME can have no other record.
  An alias record can be at the apex.
- A private hosted zone needs enableDnsSupport and enableDnsHostnames on the VPC.
- For an associated VPC, the most specific matching private zone answers. A name missing from it
  returns NXDOMAIN and the public zone is not tried, unless public DNS fallback is enabled for the zone.
  A name that exists without the requested type returns NODATA.
Not re-read, so treat as expectation to check: weighted share arithmetic and the all-unhealthy
behavior, failover selection, geolocation matching order (country, continent, default), TTL caching.
The latency table in a scenario is an ASSUMPTION supplied by the scenario author, not AWS data.
The worst-case failover time is plain arithmetic (interval x threshold + TTL), not an AWS guarantee.
Results are SIMULATED. No AWS calls.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

MAX_CNAME_DEPTH = 8


class ScenarioError(Exception):
    """The scenario is unusable."""


def _in_zone(name: str, zone: str) -> bool:
    return name == zone or name.endswith('.' + zone)


def validate_change(zone: dict, rec: dict) -> str | None:
    """Reason a record change would be rejected, or None when accepted."""
    same_name = [r for r in zone['records'] if r['name'] == rec['name']]
    if rec['type'] == 'CNAME' and rec['name'] == zone['name']:
        return 'a CNAME cannot be created at the zone apex'
    if rec['type'] == 'CNAME' and same_name:
        return f'a CNAME cannot share a name with an existing {same_name[0]["type"]} record'
    if rec['type'] != 'CNAME' and any(r['type'] == 'CNAME' for r in same_name):
        return 'the name already has a CNAME record, which excludes all other types'
    if rec['type'] == 'ALIAS' and 'alias_target' not in rec:
        return 'an alias record needs an alias target'
    if rec.get('routing', 'simple') == 'simple' and any(r['type'] == rec['type'] for r in same_name):
        return 'a record with this name and type already exists (use a routing policy with set ids for several)'
    return None


def _choose(sets: list[dict], client: dict, notes: list[str]) -> tuple[list[dict], dict[str, float]]:
    """Apply the routing policy of ``sets`` (all share one policy). Returns chosen sets and their traffic shares."""
    policy = sets[0].get('routing', 'simple')
    healthy = [s for s in sets if s.get('health', 'healthy') == 'healthy']
    if policy == 'simple':
        return sets[:1], {}
    if policy == 'weighted':
        pool = healthy or sets
        if not healthy:
            notes.append('all weighted records unhealthy: treated as healthy (documented, verify)')
        total = sum(s['weight'] for s in pool)
        return pool, {s['value']: round(s['weight'] / total, 4) for s in pool}
    if policy == 'latency':
        pool = healthy or sets
        best = min(pool, key=lambda s: client['latency_ms'][s['region']])
        notes.append(f'lowest assumed latency: {best["region"]} ({client["latency_ms"][best["region"]]} ms, scenario assumption)')
        return [best], {}
    if policy == 'failover':
        primary = next(s for s in sets if s['failover'] == 'primary')
        secondary = next(s for s in sets if s['failover'] == 'secondary')
        if primary.get('health', 'healthy') == 'healthy':
            notes.append('primary is healthy: answer is the primary')
            return [primary], {}
        if secondary.get('health', 'healthy') == 'healthy':
            notes.append('primary is unhealthy: answer is the secondary')
            return [secondary], {}
        notes.append('both unhealthy: the primary is returned (unverified)')
        return [primary], {}
    if policy == 'geolocation':
        for key in (client['geo'].get('country'), client['geo'].get('continent'), 'default'):
            match = next((s for s in sets if s['geo'] == key), None)
            if match:
                notes.append(f'geolocation match: {key}')
                return [match], {}
        notes.append('no geolocation record matches and there is no default record')
        return [], {}
    raise ScenarioError(f'unknown routing policy {policy!r}')


def resolve(scn: dict, client: dict, qname: str, depth: int = 0, force_public: bool = False) -> dict[str, Any]:
    notes: list[str] = []
    vpc = scn['vpcs'].get(client['where'])
    zone, via = scn['zones']['public'], 'public zone'
    private = [z for z in scn['zones'].get('private', []) if vpc is not None and client['where'] in z['vpcs'] and _in_zone(qname, z['name'])]
    if private and not force_public:
        if vpc['dns_support'] and vpc['dns_hostnames']:
            zone, via = max(private, key=lambda z: len(z['name'])), 'private zone'
            notes.append('private zone is used for this VPC; the public zone is not consulted')
        else:
            notes.append('VPC lacks DNS support or DNS hostnames: the private zone is ignored')
    if not _in_zone(qname, zone['name']):
        return {'rcode': 'NXDOMAIN', 'answers': [], 'shares': {}, 'via': via, 'notes': notes + ['name is outside this zone']}
    recs = [r for r in zone['records'] if r['name'] == qname]
    if not recs and via == 'private zone' and zone.get('public_fallback'):
        inner = resolve(scn, client, qname, depth, force_public=True)
        return {**inner, 'notes': notes + ['name missing from the private zone: public DNS fallback is enabled, so the public zone is tried'] + inner['notes']}
    if not recs:
        return {'rcode': 'NXDOMAIN', 'answers': [], 'shares': {}, 'via': via, 'notes': notes + [f'no record named {qname} in the {via}']}
    cname = next((r for r in recs if r['type'] == 'CNAME'), None)
    if cname:
        if depth >= MAX_CNAME_DEPTH:
            return {'rcode': 'SERVFAIL', 'answers': [], 'shares': {}, 'via': via, 'notes': notes + ['CNAME chain too long']}
        inner = resolve(scn, client, cname['value'], depth + 1, force_public)
        return {**inner, 'notes': notes + [f'{qname} CNAME {cname["value"]}'] + inner['notes']}
    sets = [r for r in recs if r['type'] in ('A', 'ALIAS')]
    if not sets:
        return {'rcode': 'NODATA', 'answers': [], 'shares': {}, 'via': via, 'notes': notes + ['name exists but has no A record']}
    chosen, shares = _choose(sets, client, notes)
    if not chosen:
        return {'rcode': 'NODATA', 'answers': [], 'shares': {}, 'via': via, 'notes': notes}
    answers = sorted({ip for s in chosen for ip in (s['alias_target']['ips'] if s['type'] == 'ALIAS' else [s['value']])})
    out = {'rcode': 'NOERROR', 'answers': answers, 'shares': shares, 'via': via, 'notes': notes}
    if sets[0].get('routing') == 'failover':
        primary = next(s for s in sets if s['failover'] == 'primary')
        hc = primary.get('health_check')
        if hc:
            out['worst_case_seconds'] = hc['interval'] * hc['threshold'] + primary['ttl']
            notes.append(f'worst case until a new query sees the secondary: {hc["interval"]}s x {hc["threshold"]} checks + {primary["ttl"]}s TTL (arithmetic, not a guarantee)')
    return out


def run_scenario(scn: dict) -> list[dict[str, Any]]:
    for key in ('vpcs', 'zones', 'clients', 'experiments'):
        if key not in scn:
            raise ScenarioError(f'scenario lacks {key!r}')
    results = []
    for exp in scn['experiments']:
        if 'change' in exp:
            reason = validate_change(scn['zones']['public'], exp['change'])
            got = {'accepted': reason is None, 'notes': [reason or 'change accepted']}
        else:
            if exp.get('client') not in scn['clients']:
                raise ScenarioError(f'experiment {exp.get("id")!r}: unknown client')
            got = resolve(scn, scn['clients'][exp['client']], exp['query'])
        ok = all(got.get(k) == v for k, v in exp['expect'].items())
        results.append({'id': exp['id'], 'question': exp['question'], 'expect': exp['expect'], 'got': got,
                        'why': exp.get('why', ''), 'matches_expectation': ok,
                        'request': exp.get('query') or f'change {exp["change"]["type"]} {exp["change"]["name"]}'})
    return results


def format_report(scn: dict, results: list[dict[str, Any]]) -> str:
    lines = [f'Scenario: {scn.get("name", "?")}', 'Evidence class: SIMULATED (offline model; rules unverified against AWS, see README)', '']
    for r in results:
        g = {k: v for k, v in r['got'].items() if k != 'notes' and v not in ([], {})}
        lines += [f'[{r["id"]}] {r["question"]}', f'  request: {r["request"]}', f'  expected: {r["expect"]}',
                  f'  simulated: {g}   {"MATCH" if r["matches_expectation"] else "MISMATCH"}']
        lines += [f'    note: {n}' for n in r['got']['notes']]
        if r['why']:
            lines.append(f'  why: {r["why"]}')
        lines.append('')
    lines.append(f'Experiments: {len(results)}  mismatches with stated expectation: {sum(not r["matches_expectation"] for r in results)}')
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline Route 53 answer model. Never contacts AWS.')
    parser.add_argument('scenario', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        scn = json.loads(args.scenario.read_text(encoding='utf-8'))
        results = run_scenario(scn)
    except (OSError, ValueError) as exc:
        print(f'ERROR: cannot read {args.scenario}: {exc}', file=sys.stderr)
        return 2
    except (ScenarioError, KeyError) as exc:
        print(f'ERROR: {exc!r}' if isinstance(exc, KeyError) else f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2) if args.json else format_report(scn, results))
    return 0 if all(r['matches_expectation'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
