"""iam-evaluation-layers: the offline model's rules, the shipped scenarios and the CLI.

They check that the model implements the documented order it claims to. They cannot
show that AWS behaves this way.
"""
from __future__ import annotations

import copy
import json
import sys

import pytest

from conftest import LIB_PYTHON, REPO_ROOT, run_tool

sys.path.insert(0, str(LIB_PYTHON))
import iam_eval  # noqa: E402

SCENARIOS = REPO_ROOT / 'labs' / 'iam-evaluation-layers' / 'scenarios'
NAMES = ('layers.json', 'org-controls.json', 'resource-policies.json')


def load(name):
    return json.loads((SCENARIOS / name).read_text(encoding='utf-8'))


def decision(scenario_name, exp_id):
    return next(r for r in iam_eval.run_scenario(load(scenario_name)) if r['id'] == exp_id)


def test_shipped_scenarios_match_their_stated_expectations():
    for name in NAMES:
        bad = [r['id'] for r in iam_eval.run_scenario(load(name)) if not r['matches_expectation']]
        assert not bad, f'{name}: {bad}'


def test_scenarios_cover_every_decision():
    seen = {r['decision'] for n in NAMES for r in iam_eval.run_scenario(load(n))}
    assert seen == set(iam_eval.DECISIONS)


def test_explicit_deny_beats_allow_and_missing_allow_is_implicit():
    assert decision('layers.json', 'L3a')['decision'] == 'explicitDeny'
    assert decision('layers.json', 'L2')['decision'] == 'implicitDeny'


def test_explicit_deny_is_found_before_a_missing_scp_allow():
    r = decision('org-controls.json', 'O3')
    assert r['decision'] == 'explicitDeny' and r['decided_by'].startswith('SCP level')


def test_boundary_and_scp_never_grant():
    assert decision('layers.json', 'L5')['decision'] == 'implicitDeny'
    assert decision('org-controls.json', 'O4')['decision'] == 'implicitDeny'


def test_direct_resource_grant_bypasses_boundary_but_not_scp():
    assert decision('resource-policies.json', 'R2')['decision'] == 'allowed'
    assert decision('org-controls.json', 'O5')['decision'] == 'implicitDeny'


def test_role_arn_versus_session_arn_grants():
    assert decision('resource-policies.json', 'R5')['decision'] == 'implicitDeny'
    assert decision('resource-policies.json', 'R6')['decision'] == 'implicitDeny'
    assert decision('resource-policies.json', 'R7')['decision'] == 'allowed'
    assert decision('resource-policies.json', 'R9a')['decision'] == 'implicitDeny'
    assert decision('resource-policies.json', 'R9b')['decision'] == 'allowed'


def test_resource_policy_deny_beats_identity_allow():
    assert decision('resource-policies.json', 'R8')['decision'] == 'explicitDeny'


def test_scp_needs_an_allow_at_every_level():
    scenario = load('org-controls.json')
    scenario['scp_levels'] = [['scp-full-access']]
    flow = next(e for e in scenario['experiments'] if e['id'] == 'O2')
    assert iam_eval.evaluate(scenario, flow)['decision'] == 'allowed'
    scenario['scp_levels'] = [['scp-full-access'], []]
    assert iam_eval.evaluate(scenario, flow)['decision'] == 'implicitDeny'


def test_wildcards_and_case():
    assert iam_eval._matches(['s3:Get*'], 'S3:getobject', True)
    assert not iam_eval._matches(['arn:aws:s3:::b/*'], 'arn:aws:s3:::B/x', False)
    assert iam_eval._matches(['arn:aws:s3:::b/?.txt'], 'arn:aws:s3:::b/a.txt', False)
    assert not iam_eval._matches(['arn:aws:s3:::b/?.txt'], 'arn:aws:s3:::b/ab.txt', False)


@pytest.mark.parametrize('extra', [{'Condition': {'Bool': {'aws:SecureTransport': 'true'}}}, {'NotAction': 's3:*'}])
def test_unsupported_elements_are_rejected_not_ignored(extra):
    scenario = load('layers.json')
    scenario['policies']['s3-read-app']['Statement'][0].update(extra)
    with pytest.raises(iam_eval.ScenarioError, match='not modeled'):
        iam_eval.run_scenario(scenario)


@pytest.mark.parametrize('principal', ['*', 'arn:aws:iam::111122223333:root'])
def test_wildcard_and_root_principals_are_rejected(principal):
    scenario = load('resource-policies.json')
    scenario['policies']['rp-alice']['Statement'][0]['Principal'] = {'AWS': principal}
    with pytest.raises(iam_eval.ScenarioError, match='not modeled'):
        iam_eval.run_scenario(scenario)


def test_unknown_policy_reference_and_bad_expectation_fail_early():
    scenario = load('layers.json')
    broken = copy.deepcopy(scenario)
    broken['principals']['reader']['identity'] = ['missing']
    with pytest.raises(iam_eval.ScenarioError, match='missing'):
        iam_eval.run_scenario(broken)
    broken = copy.deepcopy(scenario)
    broken['experiments'][0]['expect'] = 'denied'
    with pytest.raises(iam_eval.ScenarioError):
        iam_eval.run_scenario(broken)


def test_export_writes_inputs_only_and_flags_omissions(tmp_path):
    lines = iam_eval.export_simulator_inputs(load('resource-policies.json'), 'R2', tmp_path)
    assert (tmp_path / 'resource-policy.json').is_file() and (tmp_path / 'boundary.list.json').is_file()
    stored = json.loads((tmp_path / 'identity.list.json').read_text(encoding='utf-8'))
    assert isinstance(stored, list) and isinstance(stored[0], str)
    assert any('aws iam simulate-custom-policy' in l and '--region eu-north-1' in l for l in lines)
    omitted = iam_eval.export_simulator_inputs(load('org-controls.json'), 'O2', tmp_path / 'o')
    assert any('omitted' in l and 'SCPs' in l for l in omitted)


def test_cli_exit_codes_and_streams(tmp_path):
    ok = run_tool('iam-eval', 'run', SCENARIOS / 'layers.json')
    assert ok.returncode == 0 and 'SIMULATED' in ok.stdout and ok.stderr == ''
    missing = run_tool('iam-eval', 'run', tmp_path / 'nope.json')
    assert missing.returncode == 2 and missing.stdout == '' and 'ERROR' in missing.stderr
    broken = load('layers.json')
    broken['experiments'][0]['expect'] = 'explicitDeny'
    path = tmp_path / 'mismatch.json'
    path.write_text(json.dumps(broken), encoding='utf-8')
    assert run_tool('iam-eval', 'run', path).returncode == 1
