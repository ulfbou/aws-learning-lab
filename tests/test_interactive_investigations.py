import json
import os
import subprocess
import sys

import pytest

from conftest import LIB_PYTHON, REPO_ROOT, run_tool

sys.path.insert(0, str(LIB_PYTHON))
import learn_adapters
import learn_cli
import learn_schema
import learn_session
import vpc_path
import endpoint_path

SCENARIOS = ('iam-boundary', 'vpc-traffic-path', 's3-private-access')


def test_scenarios_load_and_list():
    result = run_tool('labs', 'learn', 'list', '--json')
    assert result.returncode == 0
    items = json.loads(result.stdout)
    assert [item['id'] for item in items] == list(SCENARIOS)
    for scenario_id in SCENARIOS:
        scenario, path = learn_cli._resolve_scenario(REPO_ROOT, scenario_id)
        assert scenario['id'] == scenario_id
        assert learn_schema.load_scenario(path)['mode'] == 'offline'


def test_guided_investigations_load_but_remain_out_of_default_discovery():
    listed = run_tool('labs', 'learn', 'list', '--json')
    ids = {item['id'] for item in json.loads(listed.stdout)}
    investigation_ids = {'iam-policy-investigation', 'vpc-network-path-investigation'}
    assert not investigation_ids & ids
    for scenario_id in investigation_ids:
        scenario, path = learn_cli._resolve_scenario(REPO_ROOT, scenario_id)
        assert scenario['id'] == scenario_id
        assert learn_schema.load_scenario(path)['mode'] == 'offline'


def test_investigation_evidence_omits_model_expectations_and_explanations():
    iam_scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'iam-policy-investigation')
    for choice in ('identity', 'boundary-session', 'resource-principal', 'model'):
        output, stderr, provenance, _ = learn_adapters.run_adapter(
            'iam_policy_evidence', iam_scenario, evidence_choice=choice)
        assert stderr == ''
        assert provenance in ('fixture', 'derived')
        assert 'expected:' not in output.lower()
        assert 'matches_expectation' not in output
        assert 'why:' not in output.lower()

    network_scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'vpc-network-path-investigation')
    outputs = {}
    for choice in ('routing', 'return-path', 'service-path', 'authorization', 'cost'):
        output, stderr, provenance, _ = learn_adapters.run_adapter(
            'vpc_path_evidence', network_scenario, evidence_choice=choice)
        outputs[choice] = output
        assert stderr == ''
        assert provenance in ('fixture', 'derived')
        assert 'expected:' not in output.lower()
        assert 'matches_expectation' not in output
        assert 'why:' not in output.lower()
    assert len(set(outputs.values())) == len(outputs)
    assert 'rtb-private' in outputs['routing'] and 'rtb-public' in outputs['routing']
    assert '[P2] modeled path: return-blocked' in outputs['return-path']
    assert 'authorization remains unknown' in outputs['authorization']


def test_investigation_perturbations_change_only_the_declared_result():
    iam_scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'iam-policy-investigation')
    iam_output, _, provenance, iam_extra = learn_adapters.run_adapter('iam_key_perturbation', iam_scenario)
    assert provenance == 'derived'
    assert iam_extra['baseline'] == 'explicitDeny'
    assert iam_extra['perturbed'] == 'allowed'
    assert 'why:' not in iam_output.lower() and 'expected:' not in iam_output.lower()

    network_scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'vpc-network-path-investigation')
    network_output, _, provenance, network_extra = learn_adapters.run_adapter(
        'vpc_return_rule_perturbation', network_scenario)
    assert provenance == 'derived'
    assert network_extra['baseline'] == {'P1': 'established', 'P2': 'return-blocked'}
    assert network_extra['perturbed'] == {'P1': 'established', 'P2': 'established'}
    assert 'P2=established' in network_output
    assert 'does not evaluate service authorization' in network_output
    assert 'why:' not in network_output.lower() and 'expected:' not in network_output.lower()


def test_vpc_fixture_matches_existing_evaluator():
    scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'vpc-traffic-path')
    net = scenario['fixture']['vpc']
    vpc_path.validate_scenario(net)
    results = vpc_path.run_scenario(net)
    outcomes = {result['id']: result['outcome'] for result in results}
    assert outcomes == {'P1': 'established', 'P2': 'return-blocked'}


def test_vpc_evidence_choices_are_distinct():
    scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'vpc-traffic-path')
    outputs = {}
    for operation in ('vpc_route_evidence', 'vpc_return_evidence', 'vpc_service_evidence'):
        stdout, stderr, provenance, _ = learn_adapters.run_adapter(operation, scenario)
        outputs[operation] = stdout
        assert stderr == ''
        assert provenance == 'derived'
    assert 'Evidence path: ROUTING' in outputs['vpc_route_evidence']
    assert 'Evidence path: RETURN-PATH CONTROLS' in outputs['vpc_return_evidence']
    assert 'Evidence path: SERVICE CONNECTIVITY' in outputs['vpc_service_evidence']
    assert len(set(outputs.values())) == 3


def test_vpc_perturbations_are_choice_dependent():
    scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 'vpc-traffic-path')
    nacl, _, _, _ = learn_adapters.run_adapter(
        'vpc_perturbation', scenario, perturbation_choice='remove-nacl-return')
    assert 'Baseline: P1=established, P2=return-blocked' in nacl
    assert 'Perturbed: P1=established, P2=established' in nacl

    route, _, _, _ = learn_adapters.run_adapter(
        'vpc_perturbation', scenario, perturbation_choice='remove-route')
    assert 'Baseline: P1=established, P2=return-blocked' in route
    assert 'Perturbed: P1=forward-blocked, P2=return-blocked' in route


def test_cross_week_fixture_and_iam_model_are_coherent():
    scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 's3-private-access')
    endpoint = scenario['fixture']['endpoint']
    endpoint_path.validate(endpoint)
    endpoint_results = endpoint_path.run_scenario(endpoint)
    outcomes = {result['id']: result['outcome'] for result in endpoint_results}
    assert outcomes == {'isolated': 'no-path', 'gateway': 'reachable', 'nat': 'reachable'}

    iam_out, _, iam_provenance, _ = learn_adapters.run_adapter('iam_evaluate', scenario)
    assert 'simulated: allowed' in iam_out
    assert 'simulated: explicitDeny' in iam_out
    assert 'no applicable Deny' in iam_out or 'explicit deny' in iam_out
    assert iam_provenance == 'derived'


def test_cross_week_perturbations_are_choice_dependent():
    scenario, _ = learn_cli._resolve_scenario(REPO_ROOT, 's3-private-access')
    policy, _, _, _ = learn_adapters.run_adapter(
        'endpoint_policy_perturbation', scenario, perturbation_choice='require-source-vpce')
    assert 'Baseline: isolated=no-path, gateway=reachable, nat=reachable' in policy
    assert 'Perturbed: isolated=no-path, gateway=reachable, nat=blocked-bucket-policy' in policy

    route, _, _, _ = learn_adapters.run_adapter(
        'route_perturbation', scenario, perturbation_choice='remove-gateway-route')
    assert 'Baseline: isolated=no-path, gateway=reachable, nat=reachable' in route
    assert 'Perturbed: isolated=no-path, gateway=no-path, nat=reachable' in route


def run_offline_session(tmp_path, scenario_id, inputs):
    env = dict(os.environ)
    env['COLLAB_DOWNLOAD'] = str(tmp_path / 'collab')
    result = subprocess.run([
        sys.executable, str(REPO_ROOT / 'bin' / 'labs'), 'learn', 'start', scenario_id, '--offline'
    ], cwd=REPO_ROOT, env=env, input='\n'.join(inputs) + '\n', capture_output=True,
       text=True, encoding='utf-8', check=False)
    assert result.returncode == 0, result.stderr
    base = tmp_path / 'collab' / 'labs' / 'sessions'
    directory = next(base.iterdir())
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'completed'
    assert any(event['type'] == 'prediction_committed' for event in events)
    assert any(event['type'] == 'evidence_viewed' for event in events)
    assert any(event['type'] == 'reflection_recorded' for event in events)
    assert any(event['type'] == 'session_completed' for event in events)
    prediction_index = next(i for i, event in enumerate(events)
                            if event['type'] == 'prediction_committed')
    evidence_index = next(i for i, event in enumerate(events)
                          if event['type'] == 'evidence_viewed')
    assert prediction_index < evidence_index
    report = learn_session.report_markdown(session, events,
                                           learn_cli._resolve_scenario(REPO_ROOT, scenario_id)[0])
    assert 'Transfer record' in report
    assert 'Evidence limitations' in report
    return directory, session, events, report


def test_network_and_cross_week_sessions_report_correctly(tmp_path):
    run_offline_session(tmp_path, 'vpc-traffic-path', [
        'route', 'blackhole-route', 'route-table',
        'The route is the strongest explanation until a live return-path test is available.',
        'remove-nacl-return', 'Remove the route failure and compare the next result.',
        'route-associations', 'The route-table association distinguishes topology from endpoint policy.',
    ])

    second = tmp_path / 'second'
    second.mkdir()
    _, _, cross_events, cross_report = run_offline_session(second, 's3-private-access', [
        'gateway', 'endpoint-policy', 'route-endpoint', 'inspect-iam', 'compare-cost',
        'The route, IAM/bucket policy, and cost evidence separate reachability, authorization, and isolation.',
        'require-source-vpce', 'The SourceVpce restriction can block NAT-originated requests.',
        'dns-sg', 'Private DNS and endpoint SG reachability are the next discriminators.',
    ])
    evidence_operations = [event['payload'].get('operation') for event in cross_events
                           if event['type'] == 'evidence_viewed']
    assert evidence_operations.index('endpoint_evaluate') < evidence_operations.index('iam_evaluate')
    assert evidence_operations.index('iam_evaluate') < evidence_operations.index('cost_evidence')
    assert '## Evidence and revision record' in cross_report
    assert 'endpoint_evaluate' in cross_report
    assert 'iam_evaluate' in cross_report
    assert 'cost_evidence' in cross_report
