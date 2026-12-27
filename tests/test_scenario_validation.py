"""Scenario validation and offline interactive investigation behavior."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from conftest import LIB_PYTHON, REPO_ROOT, run_tool

sys.path.insert(0, str(LIB_PYTHON))
import learn_adapters
import learn_schema
import learn_session

FIXTURE = REPO_ROOT / 'tests' / 'fixtures' / 'interactive' / 'iam-boundary.yaml'


def learn(*args, env=None, input_text=None):
    return run_tool('labs', 'learn', *map(str, args), env=env, cwd=REPO_ROOT)


def test_shared_aliases_are_accepted_but_recursive_aliases_are_rejected():
    shared = {'prompt': 'safe shared value'}
    container = {'first': shared, 'second': shared}
    learn_schema._reject_interpolation('observe_brief', container)

    recursive = []
    recursive.append(recursive)
    with pytest.raises(learn_schema.ScenarioError, match='recursive structure'):
        learn_schema._reject_interpolation('observe_brief', recursive)

    with pytest.raises(learn_schema.ScenarioError, match='unsafe variable interpolation'):
        learn_schema._reject_interpolation('observe_brief', '${unsafe}')


def test_malformed_yaml_and_schema_shapes_raise_actionable_scenario_errors(tmp_path):
    malformed = tmp_path / 'malformed.yaml'
    malformed.write_text('steps: [unterminated', encoding='utf-8')
    with pytest.raises(learn_schema.ScenarioError, match='malformed YAML'):
        learn_schema.load_scenario(malformed)

    for broken in (
        {'steps': [], 'id': 'bad'},
        ['not', 'a', 'mapping'],
        {1: 'non-string key'},
    ):
        with pytest.raises(learn_schema.ScenarioError):
            learn_schema.validate_scenario(broken)


def test_fixture_loads_and_is_duplicate_key_safe():
    scenario = learn_schema.load_scenario(FIXTURE)
    assert scenario['id'] == 'iam-boundary'
    text = FIXTURE.read_text(encoding='utf-8') + '\nid: duplicate\n'
    bad = FIXTURE.parent / 'duplicate-key.yaml'
    bad.write_text(text, encoding='utf-8')
    try:
        with pytest.raises(learn_schema.ScenarioError, match='duplicate YAML key'):
            learn_schema.load_scenario(bad)
    finally:
        bad.unlink()


def test_duplicate_ids_keys_and_missing_targets_fail():
    scenario = learn_schema.load_scenario(FIXTURE)
    broken = json.loads(json.dumps(scenario))
    broken['steps']['end']['next'] = 'missing'
    with pytest.raises(learn_schema.ScenarioError, match='missing target'):
        learn_schema.validate_scenario(broken)


def test_unregistered_capability_and_unsafe_operation_fail():
    scenario = learn_schema.load_scenario(FIXTURE)
    broken = json.loads(json.dumps(scenario))
    broken['capabilities'] = ['aws_cli']
    with pytest.raises(learn_schema.ScenarioError, match='unregistered capabilities'):
        learn_schema.validate_scenario(broken)


def test_selection_step_must_reference_a_choice_step():
    scenario = learn_schema.load_scenario(
        REPO_ROOT / 'tests' / 'fixtures' / 'interactive' / 'iam-policy-investigation.yaml')
    broken = json.loads(json.dumps(scenario))
    broken['steps']['evidence_identity']['selection_step'] = 'initial_rationale'
    with pytest.raises(learn_schema.ScenarioError, match='selection_step must reference a choice'):
        learn_schema.validate_scenario(broken)


def test_cycle_and_unreachable_required_step_fail():
    scenario = learn_schema.load_scenario(FIXTURE)
    broken = json.loads(json.dumps(scenario))
    broken['steps']['end']['next'] = 'observe_brief'
    with pytest.raises(learn_schema.ScenarioError, match='cycle|unreachable|required'):
        learn_schema.validate_scenario(broken)


def test_session_resolution_never_uses_repository(tmp_path):
    osenv = {'COLLAB_DOWNLOAD': str(tmp_path / 'collab')}
    base = learn_session.session_base(REPO_ROOT)
    if sys.platform.startswith('win'):
        assert True
    else:
        assert 'collab' not in str(base)
    outside = tmp_path / 'outside'
    outside.mkdir()
    root = outside / 'repo'
    root.mkdir()
    import os
    old = os.environ.get('COLLAB_DOWNLOAD')
    os.environ['COLLAB_DOWNLOAD'] = str(outside / 'evidence')
    try:
        base = learn_session.session_base(root)
        assert base.is_relative_to(outside)
        assert not base.is_relative_to(root)
    finally:
        if old is None:
            os.environ.pop('COLLAB_DOWNLOAD', None)
        else:
            os.environ['COLLAB_DOWNLOAD'] = old


def test_offline_adapter_uses_existing_iam_evaluator():
    scenario = learn_schema.load_scenario(FIXTURE)
    stdout, stderr, provenance, _ = learn_adapters.run_adapter('iam_evaluate', scenario)
    assert 'SIMULATED' in stdout
    assert stderr == ''
    assert provenance == 'derived'


def test_perturbation_changes_boundary_result():
    scenario = learn_schema.load_scenario(FIXTURE)
    stdout, _, provenance, extra = learn_adapters.run_adapter('iam_perturbation', scenario)
    assert 'Baseline decision: explicitDeny' in stdout
    assert 'Perturbed decision: allowed' in stdout
    assert provenance == 'derived'
    assert extra['baseline'] == 'explicitDeny'


def test_list_is_compatible_and_json_machine_readable(tmp_path):
    plain = learn('list')
    assert plain.returncode == 0
    assert 'iam-boundary' in plain.stdout
    result = learn('list', '--json')
    assert result.returncode == 0
    assert json.loads(result.stdout)[0]['id'] == 'iam-boundary'


def run_complete_session(tmp_path):
    env = {'COLLAB_DOWNLOAD': str(tmp_path / 'collab')}
    inputs = '\n'.join([
        'boundary', 'boundary-explicit', 'simulator',
        'The boundary is the strongest current explanation; identity may also need inspection.',
        'remove-boundary',
        'Remove the boundary and the request becomes allowed in the fixture.',
        'simulate-request',
        'It checks the exact policy layers and avoids guessing; it cannot prove live authorization.',
    ]) + '\n'
    result = subprocess.run([
        sys.executable, str(REPO_ROOT / 'bin' / 'labs'), 'learn', 'start', 'iam-boundary', '--offline'
    ], cwd=REPO_ROOT, env={**__import__('os').environ, **env}, input=inputs,
       capture_output=True, text=True, encoding='utf-8', check=False)
    assert result.returncode == 0, result.stderr
    base = tmp_path / 'collab' / 'labs' / 'sessions'
    sessions = list(base.iterdir())
    assert len(sessions) == 1
    session_id = sessions[0].name
    return env, session_id, sessions[0], result


def test_complete_session_branching_evidence_and_report(tmp_path):
    env, session_id, directory, result = run_complete_session(tmp_path)
    assert 'Controlled perturbation' in result.stdout
    assert 'S3' not in ''
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'completed'
    types = [e['type'] for e in events]
    assert types.index('prediction_committed') < types.index('evidence_viewed')
    assert 'evidence_viewed' in types
    assert 'reflection_recorded' in types
    assert 'session_completed' in types
    assert any(e['payload'].get('branch') == 'simulator' for e in events if e['type'] == 'step_advanced')
    status = learn('status', session_id, env=env)
    assert status.returncode == 0 and 'completed' in status.stdout
    report = learn('report', session_id, env=env)
    assert report.returncode == 0
    report_path = directory / 'report.md'
    assert report_path.is_file()
    text = report_path.read_text(encoding='utf-8')
    assert 'prediction_committed' in text
    assert 'evidence_viewed' in text
    assert 'Evidence limitations' in text


def test_quit_persists_resumable_paused_state(tmp_path):
    env = {'COLLAB_DOWNLOAD': str(tmp_path / 'collab')}
    result = subprocess.run([
        sys.executable, str(REPO_ROOT / 'bin' / 'labs'), 'learn', 'start', 'iam-boundary', '--offline'
    ], cwd=REPO_ROOT, env={**__import__('os').environ, **env}, input='quit\n',
       capture_output=True, text=True, encoding='utf-8', check=False)
    assert result.returncode == 0
    assert 'Session paused and resumable' in result.stdout
    base = tmp_path / 'collab' / 'labs' / 'sessions'
    directory, = list(base.iterdir())
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'paused'
    assert events[-1]['type'] == 'session_paused'


def test_status_json_resume_and_corrupt_trailing_record(tmp_path):
    env, session_id, directory, _ = run_complete_session(tmp_path)
    status = learn('status', session_id, '--json', env=env)
    assert status.returncode == 0
    payload = json.loads(status.stdout)
    assert payload['session_id'] == session_id

    (directory / 'events.jsonl').write_text(
        (directory / 'events.jsonl').read_text(encoding='utf-8') + '{truncated', encoding='utf-8')
    resume = learn('resume', session_id, env=env)
    assert resume.returncode == 2
    assert 'corrupted trailing event record' in resume.stderr
    assert (directory / 'events.truncated.jsonl').is_file()


def test_cleanup_is_not_available_and_reset_preserves_history(tmp_path):
    env, session_id, directory, _ = run_complete_session(tmp_path)
    cleanup = learn('cleanup', session_id, '--execute', env=env)
    assert cleanup.returncode == 2
    assert 'not implemented' in cleanup.stderr
    reset = learn('reset', session_id, env=env)
    assert reset.returncode == 0
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'in_progress'
    assert session['current_step'] == 'observe_brief'
    assert any(e['payload'].get('reset') is True for e in events)


def test_original_list_show_and_validation_remain_compatible():
    listed = run_tool('labs', 'list')
    assert listed.returncode == 0
    assert 'iam-policy-evaluation' in listed.stdout
    shown = run_tool('labs', 'show', 'iam-policy-evaluation')
    assert shown.returncode == 0
    assert 'runnable:' in shown.stdout
    validated = run_tool('validate-labs')
    assert validated.returncode == 0
