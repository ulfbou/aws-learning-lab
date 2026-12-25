"""Offline checker for VPC CIDR and subnet design (week 1, VPC design day).

Rules come from the Amazon VPC User Guide pages "VPC CIDR blocks" and "Subnet CIDR blocks", read 25 December 2026:
- A VPC or subnet IPv4 CIDR block is between /16 and /28.
- AWS reserves five addresses in every subnet (first four and last), so a subnet
  has size - 5 usable addresses.
- Subnets in one VPC must not overlap and must sit inside a VPC CIDR block.
- Networks that you want to connect (peering, Transit Gateway, VPN) must not overlap.
- An existing VPC CIDR block cannot be resized; a secondary block can be added.
- A subnet lives in exactly one Availability Zone (not re-read; widely documented).
Not checked: reserved ranges (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4), secondary-CIDR restrictions.
The rest (headroom, AZ spread per tier) is an *engineering policy* given by the scenario,
not an AWS rule, and is labeled that way in the output. Results are SIMULATED. No AWS calls.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

MIN_PREFIX, MAX_PREFIX = 16, 28   # documented VPC and subnet IPv4 CIDR limits
RESERVED = 5                      # documented reserved addresses per subnet
RFC1918 = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
POLICY = {'insufficient-hosts', 'single-az-tier'}  # codes that come from scenario policy, not an AWS rule


class ScenarioError(Exception):
    """The scenario file is unusable."""


def _net(value: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise ScenarioError(f'bad IPv4 CIDR {value!r}: {exc}') from exc


def usable(prefix: int) -> int:
    return 2 ** (32 - prefix) - RESERVED


def check_design(design: dict, defaults: dict) -> list[dict[str, str]]:
    """Return findings as ``{code, severity, detail}``. Nothing here is AWS-specific except the rules above."""
    findings: list[dict[str, str]] = []

    def add(code: str, severity: str, detail: str) -> None:
        findings.append({'code': code, 'severity': severity, 'detail': detail})

    vpc_blocks = [_net(c) for c in design['vpc_cidrs']]
    subnets = [{**s, 'net': _net(s['cidr'])} for s in design['subnets']]
    required_azs = design.get('az_required', defaults.get('az_required', 2))
    headroom = design.get('headroom', defaults.get('headroom', 0.3))

    for block in vpc_blocks:
        if not MIN_PREFIX <= block.prefixlen <= MAX_PREFIX:
            add('vpc-cidr-size', 'error', f'{block} is /{block.prefixlen}; a VPC CIDR must be /{MIN_PREFIX} to /{MAX_PREFIX}')
        if not any(block.subnet_of(r) for r in RFC1918):
            add('non-rfc1918', 'warn', f'{block} is outside RFC 1918; allowed, but may collide with public addresses you need to reach')
    for name, cidrs in design.get('connected', {}).items():
        for other in map(_net, cidrs):
            for block in vpc_blocks:
                if block.overlaps(other):
                    add(f'overlap:{name}', 'error', f'{block} overlaps {name} {other}: it cannot be routed to or peered')
    for i, s in enumerate(subnets):
        net = s['net']
        if not MIN_PREFIX <= net.prefixlen <= MAX_PREFIX:
            add('subnet-size', 'error', f'{s["name"]} {net} is /{net.prefixlen}; a subnet must be /{MIN_PREFIX} to /{MAX_PREFIX}')
        if not any(net.subnet_of(b) for b in vpc_blocks):
            add('subnet-outside-vpc', 'error', f'{s["name"]} {net} is not inside any VPC CIDR block')
        for other in subnets[i + 1:]:
            if net.overlaps(other['net']):
                add('subnet-overlap', 'error', f'{s["name"]} {net} overlaps {other["name"]} {other["net"]}')
        need = s.get('need_hosts')
        if need is not None:
            wanted = need * (1 + headroom)
            if usable(net.prefixlen) < wanted:
                add('insufficient-hosts', 'error', f'{s["name"]}: {usable(net.prefixlen)} usable < {need} needed + {int(headroom * 100)}% '
                    f'headroom = {int(wanted) + (wanted % 1 > 0)} (policy)')
    for tier in sorted({s['tier'] for s in subnets}):
        azs = {s['az'] for s in subnets if s['tier'] == tier}
        if len(azs) < required_azs:
            add('single-az-tier', 'error', f'tier {tier!r} spans {len(azs)} AZ(s) ({", ".join(sorted(azs))}); policy requires {required_azs}')
    return findings


def summarize(design: dict) -> list[str]:
    lines = ['  subnet           cidr              az         tier     total  usable']
    allocated = 0
    for s in design['subnets']:
        net = _net(s['cidr'])
        allocated += net.num_addresses
        lines.append(f'  {s["name"]:<16} {str(net):<17} {s["az"]:<10} {s["tier"]:<8} {net.num_addresses:>5}  {usable(net.prefixlen):>6}')
    total = sum(_net(c).num_addresses for c in design['vpc_cidrs'])
    lines.append(f'  allocated {allocated} of {total} addresses ({allocated * 100 // total}%); the rest is unallocated growth space (overlaps counted twice)')
    return lines


def run_scenario(scenario: dict) -> list[dict[str, Any]]:
    if 'designs' not in scenario:
        raise ScenarioError("scenario lacks 'designs'")
    defaults, results = scenario.get('defaults', {}), []
    for d in scenario['designs']:
        found = check_design(d, defaults)
        codes = sorted({f['code'] for f in found})
        results.append({'id': d['id'], 'question': d['question'], 'expect': sorted(d['expect']), 'codes': codes,
                        'why': d.get('why', ''), 'findings': found, 'summary': summarize(d),
                        'matches_expectation': codes == sorted(d['expect'])})
    return results


def format_report(scenario: dict, results: list[dict[str, Any]]) -> str:
    lines = [f'Scenario: {scenario.get("name", "?")}',
             'Evidence class: SIMULATED (documented limits applied offline; policy findings are marked "policy")', '']
    for r in results:
        lines += [f'[{r["id"]}] {r["question"]}', *r['summary'],
                  f'  expected findings: {r["expect"] or "none"}   simulated: {r["codes"] or "none"}   '
                  f'{"MATCH" if r["matches_expectation"] else "MISMATCH"}']
        lines += [f'    {f["severity"]:<5} {f["code"]}: {f["detail"]}' for f in r['findings']]
        if r['why']:
            lines.append(f'  why: {r["why"]}')
        lines.append('')
    lines.append(f'Designs: {len(results)}  mismatches with stated expectation: {sum(not r["matches_expectation"] for r in results)}')
    return '\n'.join(lines)


def sizes() -> str:
    rows = [f'/{p}  total {2 ** (32 - p):>6}  usable {usable(p):>6}' for p in range(MIN_PREFIX, MAX_PREFIX + 1)]
    return 'IPv4 prefix sizes (5 addresses reserved per subnet; the VPC itself has no such deduction)\n' + '\n'.join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline VPC CIDR and subnet design checker. Never contacts AWS.')
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run', help='check every design in a scenario JSON file')
    run.add_argument('scenario', type=Path)
    run.add_argument('--json', action='store_true')
    sub.add_parser('sizes', help='table of subnet sizes and usable addresses')
    args = parser.parse_args(argv)
    if args.command == 'sizes':
        print(sizes())
        return 0
    try:
        scenario = json.loads(args.scenario.read_text(encoding='utf-8'))
        results = run_scenario(scenario)
    except (OSError, ValueError) as exc:
        print(f'ERROR: cannot read {args.scenario}: {exc}', file=sys.stderr)
        return 2
    except (ScenarioError, KeyError) as exc:
        print(f'ERROR: {exc!r}' if isinstance(exc, KeyError) else f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2) if args.json else format_report(scenario, results))
    return 0 if all(r['matches_expectation'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
