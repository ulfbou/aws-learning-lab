"""Week 1 network labs: addressing, endpoint paths, Route 53 answers and the decision scenario.

They check that the offline models implement the rules they claim and that every shipped
scenario matches its stated expectations. They cannot show that AWS behaves this way.
"""
from __future__ import annotations

import copy
import json
import sys

import pytest

from conftest import LIB_PYTHON, REPO_ROOT, run_tool

sys.path.insert(0, str(LIB_PYTHON))
import cidr_plan  # noqa: E402
import dns_eval  # noqa: E402
import endpoint_path  # noqa: E402

LABS = REPO_ROOT / 'labs'
CIDR = LABS / 'vpc-cidr-subnet-design' / 'scenarios' / 'design-variants.json'
ENDPOINTS = LABS / 'vpc-endpoint-private-access' / 'scenarios' / 'private-service-access.json'
DNS = LABS / 'route53-resolution-and-routing' / 'scenarios' / 'resolution-and-routing.json'
DECISION = LABS / 'network-decision-scenario' / 'scenarios'


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def by_id(results):
    return {r['id']: r for r in results}


# ---------------------------------------------------------------- shipped scenarios

@pytest.mark.parametrize('tool, run, path', [
    ('cidr-plan', 'run', CIDR), ('endpoint-path', None, ENDPOINTS), ('dns-eval', None, DNS),
    ('cidr-plan', 'run', DECISION / 'cidr.json'), ('vpc-path', 'run', DECISION / 'paths.json'),
    ('endpoint-path', None, DECISION / 'endpoints.json'), ('dns-eval', None, DECISION / 'dns.json')])
def test_every_shipped_scenario_matches_its_expectations(tool, run, path):
    args = [a for a in (run, path) if a]
    result = run_tool(tool, *args)
    assert result.returncode == 0, result.stdout[-800:] + result.stderr
    assert 'SIMULATED' in result.stdout and result.stderr == ''


# ---------------------------------------------------------------- cidr_plan

def test_usable_addresses_follow_the_five_reserved():
    assert cidr_plan.usable(28) == 11 and cidr_plan.usable(24) == 251 and cidr_plan.usable(16) == 65531


def design(**changes):
    base = {'vpc_cidrs': ['10.0.0.0/16'], 'connected': {},
            'subnets': [{'name': 'a', 'cidr': '10.0.0.0/24', 'az': 'az1', 'tier': 'x'},
                        {'name': 'b', 'cidr': '10.0.1.0/24', 'az': 'az2', 'tier': 'x'}]}
    base.update(changes)
    return base


def codes(d):
    return {f['code'] for f in cidr_plan.check_design(d, {'az_required': 2, 'headroom': 0.3})}


def test_clean_design_has_no_findings():
    assert codes(design()) == set()


def test_overlap_and_containment_findings():
    assert 'overlap:office' in codes(design(connected={'office': ['10.0.128.0/17']}))
    assert 'subnet-outside-vpc' in codes(design(subnets=[{'name': 'a', 'cidr': '10.9.0.0/24', 'az': 'az1', 'tier': 'x'}]))
    assert 'subnet-overlap' in codes(design(subnets=[{'name': 'a', 'cidr': '10.0.0.0/24', 'az': 'az1', 'tier': 'x'},
                                                      {'name': 'b', 'cidr': '10.0.0.128/25', 'az': 'az2', 'tier': 'x'}]))


def test_size_limits_and_headroom_boundary():
    assert 'vpc-cidr-size' in codes(design(vpc_cidrs=['10.0.0.0/15']))
    assert 'subnet-size' in codes(design(subnets=[{'name': 'a', 'cidr': '10.0.0.0/29', 'az': 'az1', 'tier': 'x'}]))
    ok = design(subnets=[{'name': 'a', 'cidr': '10.0.0.0/24', 'az': 'az1', 'tier': 'x', 'need_hosts': 193},
                         {'name': 'b', 'cidr': '10.0.1.0/24', 'az': 'az2', 'tier': 'x'}])
    assert 'insufficient-hosts' not in codes(ok)       # 193 * 1.3 = 250.9 <= 251
    ok['subnets'][0]['need_hosts'] = 194               # 252.2 > 251
    assert 'insufficient-hosts' in codes(ok)


def test_az_spread_is_per_tier_and_policy_labeled():
    d = design(subnets=[{'name': 'a', 'cidr': '10.0.0.0/24', 'az': 'az1', 'tier': 'x'},
                        {'name': 'b', 'cidr': '10.0.1.0/24', 'az': 'az1', 'tier': 'x'}])
    assert 'single-az-tier' in codes(d) and 'single-az-tier' in cidr_plan.POLICY


def test_bad_cidr_is_a_scenario_error():
    with pytest.raises(cidr_plan.ScenarioError):
        cidr_plan.check_design(design(vpc_cidrs=['10.0.0.1/16']), {})


def test_sizes_command_lists_every_documented_prefix():
    out = run_tool('cidr-plan', 'sizes').stdout
    assert '/16' in out and '/28' in out and '/29' not in out


# ---------------------------------------------------------------- endpoint_path

def ep_results():
    return by_id(endpoint_path.run_scenario(load(ENDPOINTS)))


def test_gateway_route_beats_nat_and_interface_is_decided_by_dns():
    r = ep_results()
    assert r['P4']['path'] == 'gateway-endpoint' and r['P2']['path'] == 'nat-internet'
    assert r['I5']['path'] == 'interface-endpoint'


def test_reachability_is_not_authorization():
    r = ep_results()
    assert r['P7']['outcome'] == 'blocked-bucket-policy' and r['P5b']['outcome'] == 'blocked-endpoint-policy'


def test_other_region_bucket_ignores_the_gateway_route():
    r = ep_results()
    assert r['P8']['path'] == 'none' and r['P8b']['path'] == 'nat-internet'


def test_private_dns_needs_both_vpc_flags():
    r = ep_results()
    assert r['I2']['path'] == 'none' and r['I4']['path'] == 'none'


def test_gateway_endpoint_for_unsupported_service_is_rejected():
    scenario = load(ENDPOINTS)
    scenario['gateway_endpoints']['vpce-gw-s3']['service'] = 'sqs'
    with pytest.raises(endpoint_path.ScenarioError, match='only for'):
        endpoint_path.run_scenario(scenario)


def test_endpoint_policy_with_conditions_is_rejected():
    scenario = load(ENDPOINTS)
    scenario['policies']['only-app-data']['Statement'][0]['Condition'] = {'StringEquals': {'aws:PrincipalOrgID': 'o-x'}}
    with pytest.raises(endpoint_path.ScenarioError, match='not modeled'):
        endpoint_path.run_scenario(scenario)


# ---------------------------------------------------------------- dns_eval

def dns_results(scenario=None):
    return by_id(dns_eval.run_scenario(scenario or load(DNS)))


def test_record_change_rules():
    r = dns_results()
    assert r['D1']['got']['accepted'] is False and r['D2']['got']['accepted'] is False and r['D3']['got']['accepted'] is True


def test_split_horizon_and_association():
    r = dns_results()
    assert r['D16']['got']['via'] == 'private zone' and r['D17']['got']['rcode'] == 'NXDOMAIN'
    assert r['D15']['got']['rcode'] == 'NXDOMAIN' and r['D18']['got']['via'] == 'public zone'


def test_public_dns_fallback_changes_d17():
    scenario = load(DNS)
    scenario['zones']['private'][0]['public_fallback'] = True
    got = dns_results(scenario)['D17']['got']
    assert got['rcode'] == 'NOERROR' and set(got['answers']) == {'192.0.2.10', '192.0.2.20'}


def test_weighted_shares_and_unhealthy_record_removed():
    assert dns_results()['D5']['got']['shares'] == {'192.0.2.10': 0.9, '192.0.2.20': 0.1}
    scenario = load(DNS)
    for rec in scenario['zones']['public']['records']:
        if rec['name'] == 'app.example.com' and rec['set_id'] == 'v2':
            rec['health'] = 'unhealthy'
    assert dns_results(scenario)['D5']['got']['shares'] == {'192.0.2.10': 1.0}


def test_failover_worst_case_is_interval_times_threshold_plus_ttl():
    r = dns_results()
    assert r['D9']['got']['worst_case_seconds'] == 30 * 3 + 60 and r['D10']['got']['worst_case_seconds'] == 30 * 3 + 300


def test_geolocation_without_default_gives_nodata():
    assert dns_results()['D13']['got']['rcode'] == 'NODATA'


def test_cname_loop_stops():
    scenario = copy.deepcopy(load(DNS))
    scenario['zones']['public']['records'] += [
        {'name': 'a.example.com', 'type': 'CNAME', 'value': 'b.example.com'},
        {'name': 'b.example.com', 'type': 'CNAME', 'value': 'a.example.com'}]
    scenario['experiments'] = [{'id': 'L', 'question': 'loop', 'client': 'internet-eu', 'query': 'a.example.com',
                                'expect': {'rcode': 'SERVFAIL'}}]
    assert dns_eval.run_scenario(scenario)[0]['matches_expectation']


# ---------------------------------------------------------------- CLI behavior

def test_unusable_input_exit_codes(tmp_path):
    for tool, args in (('cidr-plan', ['run']), ('endpoint-path', []), ('dns-eval', [])):
        missing = run_tool(tool, *args, tmp_path / 'nope.json')
        assert missing.returncode == 2 and missing.stdout == '' and 'ERROR' in missing.stderr


def test_mismatch_exit_code_is_one(tmp_path):
    scenario = load(DNS)
    scenario['experiments'][3]['expect'] = {'rcode': 'NXDOMAIN'}
    path = tmp_path / 'm.json'
    path.write_text(json.dumps(scenario), encoding='utf-8')
    assert run_tool('dns-eval', path).returncode == 1
