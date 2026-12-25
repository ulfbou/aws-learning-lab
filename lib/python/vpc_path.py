"""Offline model of how a VPC decides whether one flow is delivered.

It encodes *documented* AWS behavior as small, readable rules so a learner can
compare contrasting configurations. Results are SIMULATED: they show what the
model predicts, not what AWS did. The module never contacts AWS and never reads
credentials. ``route_from_describe`` only reads a ``describe-route-tables``
JSON file that the operator saved earlier.

Modeled, per flow, in this order (forward leg, then return leg):
  security group egress (stateful) -> network ACL out (stateless, subnet edge)
  -> route table (longest prefix) -> gateway conditions -> network ACL in
  -> security group ingress.
Not modeled: IPv6, prefix lists, peering/TGW/endpoint far sides, ICMP type/code,
SG connection-tracking exceptions, NACL ephemeral ranges of the remote side,
the internet itself, and anything outside one VPC.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_SRC_PORT = 49152  # ephemeral client port used for the return leg
SOURCE_RANK = {'local': 0, 'static': 1, 'propagated': 2}  # documented tie-break order
OUTCOMES = ('established', 'forward-blocked', 'return-blocked')


class ScenarioError(Exception):
    """The scenario file is unusable (unknown name, bad value)."""


# ---------------------------------------------------------------- primitives

def _net(value: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(value, strict=False)
    except ValueError as exc:
        raise ScenarioError(f'bad IPv4 CIDR {value!r}: {exc}') from exc


def _ip(value: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise ScenarioError(f'bad IPv4 address {value!r}: {exc}') from exc


def _match_proto_port(rule: dict, proto: str, port: int) -> bool:
    if rule['protocol'] == '-1':
        return True
    if rule['protocol'] != proto:
        return False
    if proto == 'icmp':
        return True
    return rule.get('from', 0) <= port <= rule.get('to', 65535)


def nacl_decision(entries: list[dict], proto: str, remote: str, port: int) -> tuple[bool, str]:
    """First matching rule in ascending rule-number order wins; otherwise the final ``*`` deny."""
    for entry in sorted(entries, key=lambda e: e['rule']):
        if _ip(remote) in _net(entry['cidr']) and _match_proto_port(entry, proto, port):
            return entry['action'] == 'allow', f"rule {entry['rule']} {entry['action']}"
    return False, 'no rule matched: final * deny'


def sg_decision(net: dict, sg_ids: list[str], direction: str, proto: str, remote: str, port: int) -> tuple[bool, str]:
    """Allow-only union over the instance's groups; no match means implicit deny."""
    remote_groups = {g for inst in net['instances'].values() if inst['ip'] == remote
                     for g in inst['security_groups']}
    for sg_id in sg_ids:
        for index, rule in enumerate(net['security_groups'][sg_id][direction]):
            if not _match_proto_port(rule, proto, port):
                continue
            if 'cidr' in rule and _ip(remote) in _net(rule['cidr']):
                return True, f'{sg_id} {direction} rule #{index + 1} (cidr {rule["cidr"]})'
            if 'sg' in rule and rule['sg'] in remote_groups:
                return True, f'{sg_id} {direction} rule #{index + 1} (references {rule["sg"]})'
    return False, f'no {direction} rule in {", ".join(sg_ids)} matched: implicit deny'


def lookup_route(routes: list[dict], dest: str) -> dict | None:
    """Longest prefix wins; equal prefixes prefer local, then static, then propagated."""
    address = _ip(dest)
    matching = [r for r in routes if address in _net(r['dest'])]
    if not matching:
        return None
    return min(matching, key=lambda r: (-_net(r['dest']).prefixlen, SOURCE_RANK[r.get('source', 'static')]))


# ------------------------------------------------------------------ evaluator

class Trace:
    """Ordered steps of one leg. A denied step ends the leg."""

    def __init__(self) -> None:
        self.steps: list[dict[str, str]] = []

    def add(self, check: str, decision: str, detail: str) -> bool:
        self.steps.append({'check': check, 'decision': decision, 'detail': detail})
        return decision != 'deny'

    @property
    def blocked(self) -> bool:
        return any(s['decision'] == 'deny' for s in self.steps)


def _endpoint(net: dict, name: str) -> tuple[str, dict | None, str]:
    """Return (kind, instance record or None, ip)."""
    if name.startswith('internet:'):
        return 'internet', None, name.split(':', 1)[1]
    if name not in net['instances']:
        raise ScenarioError(f'unknown instance {name!r}')
    return 'instance', net['instances'][name], net['instances'][name]['ip']


def _subnet(net: dict, inst: dict) -> dict:
    return net['subnets'][inst['subnet']]


def _nacl(net: dict, trace: Trace, subnet_id: str, direction: str, proto: str, remote: str, port: int,
          label: str | None = None) -> bool:
    subnet = net['subnets'][subnet_id]
    allowed, why = nacl_decision(net['nacls'][subnet['nacl']][direction], proto, remote, port)
    return trace.add(label or f'NACL {direction} @ {subnet_id}', 'allow' if allowed else 'deny',
                     f'{subnet["nacl"]}: {why} (remote {remote}, port {port})')


def _route(net: dict, trace: Trace, subnet_id: str, dest: str) -> dict | None:
    table = net['subnets'][subnet_id]['route_table']
    route = lookup_route(net['route_tables'][table], dest)
    if route is None:
        trace.add(f'route @ {subnet_id}', 'deny', f'{table}: no route to {dest} (implicit drop)')
    else:
        trace.add(f'route @ {subnet_id}', 'info', f'{table}: {dest} matches {route["dest"]} -> {route["target"]}')
    return route


def forward_leg(net: dict, flow: dict) -> tuple[Trace, dict]:
    """Evaluate the request direction. The returned context carries what the return leg needs."""
    trace, ctx = Trace(), {}
    proto, port = flow['protocol'], flow.get('port', 0)
    src_kind, src, src_ip = _endpoint(net, flow['src'])
    dst_kind, dst, dst_ip = _endpoint(net, flow['dst'])
    ctx.update(src_kind=src_kind, dst_kind=dst_kind, src=src, dst=dst, src_ip=src_ip, dst_ip=dst_ip)
    if src_kind == dst_kind == 'internet':
        raise ScenarioError('at least one endpoint must be an instance')

    if src_kind == 'instance':
        ok, why = sg_decision(net, src['security_groups'], 'outbound', proto, dst_ip, port)
        if not trace.add('SG outbound (stateful)', 'allow' if ok else 'deny', why):
            return trace, ctx

    if src_kind == 'instance' and dst_kind == 'instance':
        if src['subnet'] == dst['subnet']:
            trace.add('subnet boundary', 'info', 'same subnet: NACL and route table are not consulted (documented)')
        else:
            if not _nacl(net, trace, src['subnet'], 'outbound', proto, dst_ip, port):
                return trace, ctx
            route = _route(net, trace, src['subnet'], dst_ip)
            if route is None or route['target'] != 'local':
                if route is not None:
                    trace.add('route target', 'deny', f'model supports only local delivery inside one VPC, got {route["target"]}')
                return trace, ctx
            if not _nacl(net, trace, dst['subnet'], 'inbound', proto, src_ip, port):
                return trace, ctx
        ok, why = sg_decision(net, dst['security_groups'], 'inbound', proto, src_ip, port)
        trace.add('SG inbound (stateful)', 'allow' if ok else 'deny', why)
        return trace, ctx

    if src_kind == 'instance':  # to the internet
        if not _nacl(net, trace, src['subnet'], 'outbound', proto, dst_ip, port):
            return trace, ctx
        route = _route(net, trace, src['subnet'], dst_ip)
        if route is None:
            return trace, ctx
        target = route['target']
        ctx['target'] = target
        if target == 'blackhole':
            trace.add('route target', 'deny', 'blackhole route: traffic is dropped (target was deleted or is unavailable)')
        elif target.startswith('igw-'):
            if src.get('public_ip'):
                trace.add('IGW', 'allow', 'source has a public IPv4 address; IGW translates it 1:1 (documented)')
            else:
                trace.add('IGW', 'deny', 'source has no public IPv4 address: IGW does not translate a private-only address (documented)')
        elif target.startswith('nat-'):
            nat = net['nat_gateways'].get(target)
            if nat is None:
                trace.add('NAT gateway', 'deny', f'{target} is not defined in this scenario')
                return trace, ctx
            ctx['nat_subnet'] = nat['subnet']
            if not _nacl(net, trace, nat['subnet'], 'inbound', proto, src_ip, port, f'NACL inbound @ NAT subnet {nat["subnet"]}'):
                return trace, ctx
            nat_route = _route(net, trace, nat['subnet'], dst_ip)
            if nat_route is None or not nat_route['target'].startswith('igw-'):
                trace.add('NAT gateway', 'deny', 'public NAT gateway must sit in a subnet whose route table sends the destination to an IGW (documented)')
                return trace, ctx
            if not _nacl(net, trace, nat['subnet'], 'outbound', proto, dst_ip, port, f'NACL outbound @ NAT subnet {nat["subnet"]}'):
                return trace, ctx
            trace.add('NAT gateway', 'allow', f'{target} translates to its Elastic IP (assumed allocated; not modeled)')
        else:
            trace.add('route target', 'info', f'{target}: far side not modeled; assumed to forward')
        if not trace.blocked:
            trace.add('remote host', 'info', 'internet host assumed reachable and answering (not modeled)')
        return trace, ctx

    # from the internet to an instance
    if not dst.get('public_ip'):
        trace.add('IGW', 'deny', 'destination has no public IPv4 address: the internet cannot address a private IP (documented)')
        return trace, ctx
    trace.add('IGW', 'allow', 'destination public IPv4 is translated to its private IP (documented)')
    if not _nacl(net, trace, dst['subnet'], 'inbound', proto, src_ip, port):
        return trace, ctx
    ok, why = sg_decision(net, dst['security_groups'], 'inbound', proto, src_ip, port)
    trace.add('SG inbound (stateful)', 'allow' if ok else 'deny', why)
    return trace, ctx


def return_leg(net: dict, flow: dict, ctx: dict) -> Trace:
    """Evaluate the response. Security groups track the connection; NACLs and routes still apply."""
    trace = Trace()
    proto, port = flow['protocol'], flow.get('port', 0)
    src_port = flow.get('src_port', DEFAULT_SRC_PORT)
    src, dst, src_ip, dst_ip = ctx['src'], ctx['dst'], ctx['src_ip'], ctx['dst_ip']
    reply_port = src_port  # the reply is addressed to the client's ephemeral port

    if ctx['src_kind'] == 'instance' and ctx['dst_kind'] == 'instance':
        trace.add('SG (tracked)', 'info', 'response allowed by connection tracking; no SG rule is evaluated')
        if src['subnet'] == dst['subnet']:
            trace.add('subnet boundary', 'info', 'same subnet: NACL and route table are not consulted (documented)')
            return trace
        if not _nacl(net, trace, dst['subnet'], 'outbound', proto, src_ip, reply_port):
            return trace
        route = _route(net, trace, dst['subnet'], src_ip)
        if route is None or route['target'] != 'local':
            if route is not None:
                trace.add('route target', 'deny', f'model supports only local delivery, got {route["target"]}')
            return trace
        _nacl(net, trace, src['subnet'], 'inbound', proto, dst_ip, reply_port)
        return trace

    if ctx['src_kind'] == 'instance':  # reply from the internet
        trace.add('SG (tracked)', 'info', 'response allowed by connection tracking; no SG rule is evaluated')
        if ctx.get('nat_subnet'):
            if not _nacl(net, trace, ctx['nat_subnet'], 'inbound', proto, dst_ip, reply_port, f'NACL inbound @ NAT subnet {ctx["nat_subnet"]}'):
                return trace
            if not _nacl(net, trace, ctx['nat_subnet'], 'outbound', proto, src_ip, reply_port, f'NACL outbound @ NAT subnet {ctx["nat_subnet"]}'):
                return trace
        _nacl(net, trace, src['subnet'], 'inbound', proto, dst_ip, reply_port)
        return trace

    # reply from an instance to an internet client
    trace.add('SG (tracked)', 'info', 'response allowed by connection tracking; no SG rule is evaluated')
    if not _nacl(net, trace, dst['subnet'], 'outbound', proto, src_ip, reply_port):
        return trace
    route = _route(net, trace, dst['subnet'], src_ip)
    if route is None:
        return trace
    if route['target'].startswith('igw-'):
        trace.add('IGW', 'allow', 'reply leaves through the IGW and is translated to the public IPv4 (documented)')
    else:
        trace.add('return path', 'deny', f'reply routes to {route["target"]}, not an IGW: it will not reach the client as a reply from the public IP (documented)')
    return trace


def evaluate(net: dict, flow: dict) -> dict[str, Any]:
    """Outcome plus both traces. The return leg is evaluated only if the forward leg is delivered."""
    forward, ctx = forward_leg(net, flow)
    if forward.blocked:
        return {'outcome': 'forward-blocked', 'forward': forward.steps, 'return': []}
    back = return_leg(net, flow, ctx)
    return {'outcome': 'return-blocked' if back.blocked else 'established',
            'forward': forward.steps, 'return': back.steps}


# --------------------------------------------------------------- scenarios

def validate_scenario(scenario: dict) -> None:
    """Fail early, with a plain message, on references the evaluator would trip over."""
    for key in ('network', 'experiments'):
        if key not in scenario:
            raise ScenarioError(f'scenario lacks {key!r}')
    net = scenario['network']
    for key in ('subnets', 'route_tables', 'nacls', 'security_groups', 'instances'):
        net.setdefault(key, {})
    net.setdefault('nat_gateways', {})
    for sid, subnet in net['subnets'].items():
        _net(subnet['cidr'])
        for field, pool in (('route_table', 'route_tables'), ('nacl', 'nacls')):
            if subnet[field] not in net[pool]:
                raise ScenarioError(f'subnet {sid} references unknown {field} {subnet[field]!r}')
    for name, inst in net['instances'].items():
        _ip(inst['ip'])
        inst.setdefault('public_ip', None)
        if inst['subnet'] not in net['subnets']:
            raise ScenarioError(f'instance {name} references unknown subnet {inst["subnet"]!r}')
        for sg in inst['security_groups']:
            if sg not in net['security_groups']:
                raise ScenarioError(f'instance {name} references unknown security group {sg!r}')
    for table in net['route_tables'].values():
        for route in table:
            _net(route['dest'])
            if route.get('source', 'static') not in SOURCE_RANK:
                raise ScenarioError(f'unknown route source {route.get("source")!r}')
    for exp in scenario['experiments']:
        if exp.get('expect') not in OUTCOMES:
            raise ScenarioError(f'experiment {exp.get("id")!r}: expect must be one of {OUTCOMES}')


def run_scenario(scenario: dict) -> list[dict[str, Any]]:
    validate_scenario(scenario)
    results = []
    for exp in scenario['experiments']:
        result = evaluate(scenario['network'], exp['flow'])
        results.append({'id': exp['id'], 'question': exp['question'], 'flow': exp['flow'], 'expect': exp['expect'],
                        'why': exp.get('why', ''), 'matches_expectation': result['outcome'] == exp['expect'], **result})
    return results


def format_report(scenario: dict, results: list[dict[str, Any]]) -> str:
    lines = [f'Scenario: {scenario.get("name", "?")}', 'Evidence class: SIMULATED (offline model of documented behavior; not observed in AWS)', '']
    for r in results:
        flow = r['flow']
        lines += [f'[{r["id"]}] {r["question"]}',
                  f'  flow: {flow["src"]} -> {flow["dst"]} {flow["protocol"]}/{flow.get("port", "-")}',
                  f'  expected: {r["expect"]}   simulated: {r["outcome"]}   '
                  f'{"MATCH" if r["matches_expectation"] else "MISMATCH"}']
        for leg in ('forward', 'return'):
            if not r[leg]:
                lines.append(f'  {leg}: not evaluated' if leg == 'return' else f'  {leg}: -')
                continue
            lines.append(f'  {leg}:')
            lines += [f'    {s["decision"]:<5} {s["check"]}: {s["detail"]}' for s in r[leg]]
        if r['why']:
            lines.append(f'  why: {r["why"]}')
        lines.append('')
    mismatches = sum(not r['matches_expectation'] for r in results)
    lines.append(f'Experiments: {len(results)}  mismatches with stated expectation: {mismatches}')
    return '\n'.join(lines)


# ------------------------------------------------------- describe-route-tables

def route_from_describe(document: dict, dest: str) -> list[str]:
    """Apply the routing rule to a saved ``aws ec2 describe-route-tables`` response (offline)."""
    lines, skipped = [], 0
    for table in document.get('RouteTables', []):
        routes = []
        for raw in table.get('Routes', []):
            if 'DestinationCidrBlock' not in raw:
                skipped += 1
                continue
            if raw.get('State') == 'blackhole':
                target = 'blackhole'
            else:
                target = next((raw[k] for k in ('GatewayId', 'NatGatewayId', 'TransitGatewayId', 'VpcPeeringConnectionId',
                                                'NetworkInterfaceId', 'InstanceId', 'EgressOnlyInternetGatewayId',
                                                'VpcEndpointId') if k in raw), 'unknown')
            source = {'CreateRouteTable': 'local', 'EnableVgwRoutePropagation': 'propagated'}.get(raw.get('Origin'), 'static')
            routes.append({'dest': raw['DestinationCidrBlock'], 'target': 'local' if target == 'local' else target, 'source': source})
        winner = lookup_route(routes, dest)
        label = table.get('RouteTableId', '<unnamed>')
        lines.append(f'{label}: {dest} -> ' + (f'{winner["target"]} via {winner["dest"]} ({winner["source"]})' if winner else 'no matching route (dropped)'))
    if skipped:
        lines.append(f'Skipped {skipped} route(s) without DestinationCidrBlock (prefix lists, IPv6): not modeled.')
    if not lines:
        lines.append('No route tables in input.')
    return lines


# ----------------------------------------------------------------------- CLI

def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ScenarioError(f'cannot read {path}: {exc}') from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline VPC traffic-path model. Never contacts AWS.')
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run', help='evaluate every experiment in a scenario JSON file')
    run.add_argument('scenario', type=Path)
    run.add_argument('--json', action='store_true', help='machine-readable output')
    route = sub.add_parser('route', help='apply the route-selection rule to a saved describe-route-tables JSON file')
    route.add_argument('describe_file', type=Path)
    route.add_argument('destination')
    args = parser.parse_args(argv)
    try:
        if args.command == 'route':
            print('\n'.join(route_from_describe(_load(args.describe_file), args.destination)))
            return 0
        scenario = _load(args.scenario)
        results = run_scenario(scenario)
    except ScenarioError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2) if args.json else format_report(scenario, results))
    return 0 if all(r['matches_expectation'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
