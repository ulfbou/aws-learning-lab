"""vpc-traffic-path-evaluation: the offline model's rules, the shipped scenarios and the CLI.

These tests check that the model implements the documented rules it claims to. They
cannot show that AWS behaves this way; only the lab's optional read-only comparison can.
"""
from __future__ import annotations

import copy
import json
import sys

import pytest

from conftest import LIB_PYTHON, REPO_ROOT, run_tool

sys.path.insert(0, str(LIB_PYTHON))
import vpc_path  # noqa: E402

SCENARIOS = REPO_ROOT / 'labs' / 'vpc-traffic-path-evaluation' / 'scenarios'


def load(name):
    return json.loads((SCENARIOS / name).read_text(encoding='utf-8'))


def test_shipped_scenarios_match_their_stated_expectations():
    for name in ('tiered-baseline.json', 'failure-cases.json'):
        results = vpc_path.run_scenario(load(name))
        bad = [r['id'] for r in results if not r['matches_expectation']]
        assert not bad, f'{name}: {bad}'


def test_scenarios_cover_every_outcome():
    outcomes = {r['outcome'] for n in ('tiered-baseline.json', 'failure-cases.json')
                for r in vpc_path.run_scenario(load(n))}
    assert outcomes == set(vpc_path.OUTCOMES)


def test_nacl_first_match_by_rule_number_not_list_order():
    entries = [{'rule': 200, 'protocol': '-1', 'cidr': '0.0.0.0/0', 'action': 'deny'},
               {'rule': 100, 'protocol': '-1', 'cidr': '0.0.0.0/0', 'action': 'allow'}]
    assert vpc_path.nacl_decision(entries, 'tcp', '198.51.100.7', 443)[0] is True


def test_nacl_without_match_is_final_deny():
    allowed, why = vpc_path.nacl_decision([], 'tcp', '198.51.100.7', 443)
    assert not allowed and 'final' in why


def test_longest_prefix_beats_order_and_blackhole_does_not_fall_through():
    routes = [{'dest': '0.0.0.0/0', 'target': 'igw-1'}, {'dest': '10.0.0.0/8', 'target': 'vgw-1'},
              {'dest': '10.1.0.0/16', 'target': 'blackhole'}]
    assert vpc_path.lookup_route(routes, '10.1.2.3')['target'] == 'blackhole'
    assert vpc_path.lookup_route(routes, '10.9.2.3')['target'] == 'vgw-1'
    assert vpc_path.lookup_route(routes, '8.8.8.8')['target'] == 'igw-1'


def test_equal_prefix_prefers_local_then_static_then_propagated():
    routes = [{'dest': '10.0.0.0/16', 'target': 'vgw-1', 'source': 'propagated'},
              {'dest': '10.0.0.0/16', 'target': 'pcx-1', 'source': 'static'},
              {'dest': '10.0.0.0/16', 'target': 'local', 'source': 'local'}]
    assert vpc_path.lookup_route(routes, '10.0.0.5')['target'] == 'local'
    assert vpc_path.lookup_route(routes[:2], '10.0.0.5')['target'] == 'pcx-1'


def test_no_route_means_none():
    assert vpc_path.lookup_route([{'dest': '10.0.0.0/16', 'target': 'local'}], '8.8.8.8') is None


def test_security_group_is_allow_only_and_default_is_deny():
    net = load('tiered-baseline.json')['network']
    assert vpc_path.sg_decision(net, ['sg-db'], 'inbound', 'tcp', '10.0.2.10', 5432)[0]
    assert not vpc_path.sg_decision(net, ['sg-db'], 'inbound', 'tcp', '10.0.1.10', 5432)[0]
    assert not vpc_path.sg_decision(net, ['sg-db'], 'inbound', 'tcp', '10.0.2.10', 5433)[0]


def test_return_leg_not_evaluated_when_forward_is_blocked():
    scenario = load('tiered-baseline.json')
    result = vpc_path.evaluate(scenario['network'], scenario['experiments'][1]['flow'])
    assert result['outcome'] == 'forward-blocked' and result['return'] == []


def test_removing_the_ephemeral_allow_flips_established_to_return_blocked():
    scenario = load('failure-cases.json')
    net = copy.deepcopy(scenario['network'])
    flow = {'src': 'internet:203.0.113.99', 'dst': 'web-order-good', 'protocol': 'tcp', 'port': 443}
    assert vpc_path.evaluate(net, flow)['outcome'] == 'established'
    net['nacls']['acl-order-good']['outbound'] = []
    assert vpc_path.evaluate(net, flow)['outcome'] == 'return-blocked'


def test_unknown_references_fail_early():
    scenario = load('tiered-baseline.json')
    scenario['network']['instances']['web']['security_groups'] = ['sg-missing']
    with pytest.raises(vpc_path.ScenarioError, match='sg-missing'):
        vpc_path.run_scenario(scenario)


def test_invalid_expectation_is_rejected():
    scenario = load('tiered-baseline.json')
    scenario['experiments'][0]['expect'] = 'maybe'
    with pytest.raises(vpc_path.ScenarioError):
        vpc_path.run_scenario(scenario)


def test_route_from_describe_applies_longest_prefix_and_reports_skips():
    document = {'RouteTables': [{'RouteTableId': 'rtb-example', 'Routes': [
        {'DestinationCidrBlock': '10.0.0.0/16', 'GatewayId': 'local', 'Origin': 'CreateRouteTable', 'State': 'active'},
        {'DestinationCidrBlock': '0.0.0.0/0', 'NatGatewayId': 'nat-1', 'Origin': 'CreateRoute', 'State': 'blackhole'},
        {'DestinationPrefixListId': 'pl-example', 'GatewayId': 'vpce-1', 'Origin': 'CreateRoute', 'State': 'active'}]}]}
    lines = vpc_path.route_from_describe(document, '8.8.8.8')
    assert 'blackhole' in lines[0] and 'rtb-example' in lines[0]
    assert 'Skipped 1' in lines[-1]


def test_cli_exit_codes_and_streams(tmp_path):
    ok = run_tool('vpc-path', 'run', SCENARIOS / 'failure-cases.json')
    assert ok.returncode == 0 and 'SIMULATED' in ok.stdout and ok.stderr == ''
    missing = run_tool('vpc-path', 'run', tmp_path / 'nope.json')
    assert missing.returncode == 2 and missing.stdout == '' and 'ERROR' in missing.stderr
    broken = load('tiered-baseline.json')
    broken['experiments'][0]['expect'] = 'forward-blocked'
    path = tmp_path / 'mismatch.json'
    path.write_text(json.dumps(broken), encoding='utf-8')
    mismatch = run_tool('vpc-path', 'run', path)
    assert mismatch.returncode == 1 and 'MISMATCH' in mismatch.stdout
