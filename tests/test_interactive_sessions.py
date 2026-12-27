"""Regressions for offline execution and persisted session boundaries."""
import hashlib
import json
import subprocess
import sys
from contextlib import redirect_stdout
from io import StringIO

import pytest

from conftest import LIB_PYTHON, REPO_ROOT

sys.path.insert(0, str(LIB_PYTHON))
import aws_adapters
import learn_cli
import learn_schema
import learn_session


@pytest.mark.parametrize('use_subprocess', [True, False])
def test_mocked_execution_rejects_all_callable_executors(use_subprocess, monkeypatch):
    called = []
    def forbidden(*args, **kwargs):
        called.append(True)
        raise AssertionError('executor must not be invoked')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    executor = subprocess.run if use_subprocess else forbidden
    with pytest.raises(aws_adapters.AwsAdapterError, match='response mappings'):
        aws_adapters.execute_mocked('sts.get_caller_identity', {}, None, None,
                                    executor=executor, expected_account_id='111122223333')
    assert called == []


def test_mocked_failure_never_claims_an_aws_observation():
    result = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, None, None,
        executor=({'stderr': 'AccessDenied', 'returncode': 254},),
        expected_account_id='111122223333')
    assert result.operation is None
    assert result.preflight.provenance == 'aws_simulated'
    assert result.preflight.raw_stdout is None


def test_session_identifier_cannot_escape_external_workspace(tmp_path, monkeypatch):
    root = tmp_path / 'repo'
    root.mkdir()
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    with pytest.raises(learn_session.SessionError, match='session ID'):
        learn_session.resolve_session(root, '..')


def test_trailing_corruption_quarantine_is_idempotent(tmp_path):
    directory = tmp_path / 'session'
    directory.mkdir()
    (directory / 'session.json').write_text('{}', encoding='utf-8')
    (directory / 'events.jsonl').write_text(json.dumps({'sequence': 1, 'type': 'session_started', 'payload': {}}) + '\n{trailing', encoding='utf-8')
    for _ in range(2):
        with pytest.raises(learn_session.SessionError, match='trailing.*events.truncated.jsonl'):
            learn_session.load_session(directory)
    lines = (directory / 'events.truncated.jsonl').read_text(encoding='utf-8').splitlines()
    assert len(lines) == 1


def test_trailing_corruption_is_quarantined_separately(tmp_path):
    directory = tmp_path / 'session'
    directory.mkdir()
    (directory / 'session.json').write_text('{}', encoding='utf-8')
    (directory / 'events.jsonl').write_text(json.dumps({'sequence': 1, 'type': 'session_started', 'payload': {}}) + '\n{trailing', encoding='utf-8')
    with pytest.raises(learn_session.SessionError, match='trailing.*events.truncated.jsonl'):
        learn_session.load_session(directory)
    assert (directory / 'events.truncated.jsonl').is_file()
    assert not (directory / 'events.interior-corrupted.jsonl').exists()


def test_interior_corruption_is_quarantined_separately(tmp_path):
    directory = tmp_path / 'session'
    directory.mkdir()
    (directory / 'session.json').write_text('{}', encoding='utf-8')
    (directory / 'events.jsonl').write_text('{interior\n' + json.dumps({'sequence': 2, 'type': 'session_started', 'payload': {}}) + '\n', encoding='utf-8')
    with pytest.raises(learn_session.SessionError, match='interior.*events.interior-corrupted.jsonl'):
        learn_session.load_session(directory)
    assert (directory / 'events.interior-corrupted.jsonl').is_file()
    assert not (directory / 'events.truncated.jsonl').exists()


def test_timeout_persists_uncertain_aws_outcome_and_blocks_retry(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    session, directory = learn_session.create_session(
        REPO_ROOT, 'iam-boundary', learn_cli.fixture_scenario_path(REPO_ROOT),
        'lab-profile', 'eu-north-1', True)
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    argv = ['aws', 'iam', 'get-role']
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': identity}, {'error': 'timeout', 'stderr': 'timed out'}),
        expected_account_id='111122223333',
        request_callback=learn_session.aws_request_callback(directory, session, 'aws_evidence'),
        completion_callback=learn_session.aws_completion_callback(directory, session, 'aws_evidence'))
    assert result.operation is not None and result.operation.timeout
    _, events = learn_session.load_session(directory)
    assert [event['type'] for event in events[-2:]] == ['operation_uncertain', 'session_paused']
    assert not any(event['type'] == 'operation_completed'
                   and event['payload'].get('operation') == 'iam.get_role' for event in events)
    assert learn_session.mark_unresolved_aws_operations(directory, session) == [
        {'step': 'aws_evidence', 'operation': 'iam.get_role'}]
    callback = learn_session.aws_request_callback(directory, session, 'aws_evidence')
    with pytest.raises(learn_session.SessionError, match='uncertain outcome'):
        callback('iam.get_role', argv)


def test_mocked_aws_callbacks_persist_ordered_session_events(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    session, directory = learn_session.create_session(
        REPO_ROOT, 'iam-boundary', learn_cli.fixture_scenario_path(REPO_ROOT),
        'lab-profile', 'eu-north-1', True)
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': identity}, {'stdout': '{}'}), expected_account_id='111122223333',
        request_callback=learn_session.aws_request_callback(directory, session, 'aws_evidence'),
        completion_callback=learn_session.aws_completion_callback(directory, session, 'aws_evidence'))
    assert result.operation is not None
    _, events = learn_session.load_session(directory)
    aws_events = [event for event in events if event['type'] in ('operation_requested', 'operation_completed')]
    assert [(event['type'], event['payload']['operation']) for event in aws_events] == [
        ('operation_requested', 'sts.get_caller_identity'),
        ('operation_completed', 'sts.get_caller_identity'),
        ('operation_requested', 'iam.get_role'),
        ('operation_completed', 'iam.get_role')]


def test_interactive_resume_marks_interrupted_aws_request_uncertain_before_retry(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, False)
    operation_step = 'evidence_identity'
    operation = scenario['steps'][operation_step]['operation']
    learn_session.append_event(directory, session, 'step_advanced', 'observe_brief',
                               {'from': 'observe_brief', 'to': operation_step}, 'derived')
    learn_session.record_aws_operation_request(directory, session, operation_step, operation,
                                               ['aws', 'iam', 'get-role'])
    def forbidden(*args, **kwargs):
        raise AssertionError('uncertain AWS operation must not be retried')
    monkeypatch.setattr(learn_cli.learn_adapters, 'run_adapter', forbidden)
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 2
    _, events = learn_session.load_session(directory)
    assert any(event['type'] == 'operation_uncertain'
               and event['payload'].get('operation') == operation for event in events)
    assert not any(event['type'] == 'operation_completed' for event in events)


def test_report_reconstructs_prediction_revision_evidence_and_transfer(tmp_path):
    session = {'session_id': 'test', 'scenario_id': 'iam-boundary', 'status': 'completed', 'offline': True}
    events = [
        {'sequence': 1, 'timestamp': '2026-01-01T00:00:00Z', 'step': 'predict_boundary', 'type': 'prediction_committed', 'payload': {'option_id': 'boundary-explicit'}, 'provenance': 'learner_claim', 'evidence_refs': []},
        {'sequence': 2, 'timestamp': '2026-01-01T00:00:01Z', 'step': 'evidence_boundary', 'type': 'evidence_viewed', 'payload': {'operation': 'boundary_match'}, 'provenance': 'fixture', 'evidence_refs': ['evidence/test.stdout.txt']},
        {'sequence': 3, 'timestamp': '2026-01-01T00:00:02Z', 'step': 'transfer_reflection', 'type': 'reflection_recorded', 'payload': {'text': 'inspect trust'}, 'provenance': 'learner_claim', 'evidence_refs': []},
    ]
    scenario = learn_schema.load_scenario(learn_cli.fixture_scenario_path(REPO_ROOT))
    report = learn_session.report_markdown(session, events, scenario)
    assert 'Prediction and choice record' in report
    assert 'Evidence and revision record' in report
    assert 'Transfer record' in report
    assert 'evidence/test.stdout.txt' in report


def test_replay_recovers_a_completed_step_after_stale_checkpoint(tmp_path):
    directory = tmp_path / 'session'
    directory.mkdir()
    checkpoint = {'current_step': 'before', 'status': 'in_progress'}
    (directory / 'session.json').write_text(json.dumps(checkpoint), encoding='utf-8')
    (directory / 'events.jsonl').write_text(json.dumps({
        'sequence': 1, 'type': 'step_advanced', 'payload': {'from': 'before', 'to': 'after'}
    }) + '\n', encoding='utf-8')
    session, _ = learn_session.load_session(directory)
    assert session['current_step'] == 'after'


def test_prediction_is_required_on_every_evidence_path():
    scenario = learn_schema.load_scenario(learn_cli.fixture_scenario_path(REPO_ROOT))
    scenario['steps']['observe_brief']['options'].append(
        {'id': 'skip', 'label': 'Skip prediction', 'next': 'evidence_identity'})
    with pytest.raises(learn_schema.ScenarioError, match='before a prediction'):
        learn_schema.validate_scenario(scenario)


def test_session_rejects_changed_scenario(tmp_path, monkeypatch):
    path = tmp_path / 'scenario.yaml'
    path.write_text(learn_cli.fixture_scenario_path(REPO_ROOT).read_text(encoding='utf-8'), encoding='utf-8')
    scenario = learn_schema.load_scenario(path)
    session = {'scenario_id': scenario['id'], 'scenario_digest': learn_session.scenario_digest(path)}
    monkeypatch.setattr(learn_cli, 'fixture_scenario_path', lambda root: path)
    path.write_text(path.read_text(encoding='utf-8') + '\n', encoding='utf-8')
    with pytest.raises(learn_session.SessionError, match='scenario has changed'):
        learn_cli._session_scenario(tmp_path, session)


def test_resume_recovers_committed_choice_before_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    learn_session.append_event(directory, session, 'choice_recorded', 'observe_brief',
                               {'option_id': 'identity', 'label': 'identity'}, 'learner_claim')
    learn_session.append_event(directory, session, 'session_paused', 'observe_brief',
                               {'reason': 'ctrl-c'}, 'learner_claim')
    monkeypatch.setattr('builtins.input', lambda _: 'quit')
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    session, events = learn_session.load_session(directory)
    assert session['current_step'] == 'predict_identity'
    assert len([e for e in events if e['type'] == 'choice_recorded']) == 1
    assert any(e['type'] == 'step_advanced' and e['payload'].get('to') == 'predict_identity' for e in events)


def test_operation_completion_without_evidence_is_not_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    learn_session.append_event(directory, session, 'step_advanced', 'select_evidence',
                               {'from': 'select_evidence', 'to': 'evidence_identity'}, 'derived')
    learn_session.append_event(directory, session, 'operation_completed', 'evidence_identity',
                               {'operation': 'identity_match'}, 'fixture')
    monkeypatch.setattr('builtins.input', lambda _: 'quit')
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    _, events = learn_session.load_session(directory)
    evidence = [e for e in events if e['type'] == 'evidence_viewed']
    assert len(evidence) == 1
    assert all((directory / ref).is_file() for ref in evidence[0]['evidence_refs'])


def test_completed_operation_recovers_evidence_without_reexecution(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    learn_session.append_event(directory, session, 'step_advanced', 'select_evidence',
                               {'from': 'select_evidence', 'to': 'evidence_identity'}, 'derived')
    refs = learn_session.save_evidence(directory, 'saved', 'identity_match', 'saved output', '', 'fixture', {})
    learn_session.append_event(directory, session, 'operation_requested', 'evidence_identity',
                               {'operation': 'identity_match'}, 'fixture', refs)
    learn_session.append_event(directory, session, 'operation_completed', 'evidence_identity',
                               {'operation': 'identity_match'}, 'fixture', refs)
    def forbidden(*args, **kwargs):
        raise AssertionError('completed operation must not run again')
    monkeypatch.setattr(learn_cli.learn_adapters, 'run_adapter', forbidden)
    monkeypatch.setattr('builtins.input', lambda _: 'quit')
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    _, events = learn_session.load_session(directory)
    assert len([e for e in events if e['type'] == 'operation_completed']) == 1
    assert any(e['type'] == 'evidence_viewed' and e['evidence_refs'] == refs for e in events)


@pytest.mark.parametrize('operation,parameters', [
    ('iam.get_role', {}),
    ('iam.get_role', {'role_name': 'deploy', 'unexpected': 'value'}),
    ('sts.get_caller_identity', {'unexpected': 'value'}),
])
def test_invalid_parameter_sets_fail_before_preflight(operation, parameters):
    called = []
    def executor(*args, **kwargs):
        called.append(True)
        raise AssertionError('preflight must not run')
    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid target parameters'):
        aws_adapters.execute(operation, parameters, 'lab-profile', 'eu-north-1', executor=executor,
                             allow_live=True, expected_account_id='111122223333', cost_authorized=True)
    assert called == []


def test_live_execution_rejects_caller_supplied_executor():
    calls = []
    def executor(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, '{}', '')
    with pytest.raises(aws_adapters.AwsAdapterError, match='caller-supplied executors are prohibited'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
                             executor=executor, allow_live=True,
                             expected_account_id='111122223333', timeout=17,
                             cost_authorized=True)
    assert calls == []


def test_non_object_sts_response_fails_closed():
    result = aws_adapters.execute_mocked('sts.get_caller_identity', {}, None, None,
                                         executor=({'stdout': '[]'},),
                                         expected_account_id='111122223333')
    assert result.operation is None
    assert result.preflight.error_class == 'STSIdentityValidationError'
    assert result.preflight.raw_stdout is None


def test_quoted_credentials_are_redacted_and_hashes_match_disk(tmp_path):
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    secret = 'synthetic-sensitive-value'
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1',
        executor=({'stdout': identity}, {'stdout': json.dumps({'SecretAccessKey': secret}) + '\n'}),
        expected_account_id='111122223333')
    assert result.operation is not None
    refs = aws_adapters.save_evidence(tmp_path, 'event', result.operation)
    stdout = (tmp_path / refs[0]).read_bytes()
    metadata = json.loads((tmp_path / refs[2]).read_text(encoding='utf-8'))
    assert secret.encode() not in stdout
    assert metadata['redacted'] is True
    assert metadata['stdout_sha256'] == hashlib.sha256(stdout).hexdigest()


def test_strict_malformed_schema_fields_fail_actionably():
    scenario = learn_schema.load_scenario(learn_cli.fixture_scenario_path(REPO_ROOT))
    scenario['completion'] = {'summary': 'missing title'}
    with pytest.raises(learn_schema.ScenarioError, match='completion'):
        learn_schema.validate_scenario(scenario)


def test_reversible_back_does_not_cross_revealed_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    answers = iter(['boundary', 'back', 'quit'])
    monkeypatch.setattr('builtins.input', lambda _: next(answers))
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    session, events = learn_session.load_session(directory)
    assert any(e.get('payload', {}).get('back') is True for e in events)


def test_perturbation_choices_change_distinct_assumptions():
    scenario = learn_schema.load_scenario(learn_cli.fixture_scenario_path(REPO_ROOT))
    options = scenario['steps']['perturbation']['options']
    assert {option['id'] for option in options} == {'remove-boundary', 'change-resource'}
    outputs = [learn_cli.learn_adapters.run_adapter(scenario['steps'][option['next']]['operation'], scenario)
               for option in options]
    assert 'remove the permissions boundary' in outputs[0][0]
    assert 'outside the denied prefix' in outputs[1][0]
    assert all(result[3]['baseline'] == 'explicitDeny' and result[3]['perturbed'] == 'allowed'
               for result in outputs)


def test_evidence_control_displays_recorded_source_and_limitations(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    refs = learn_session.save_evidence(directory, 'saved', 'identity_match', 'fixture evidence', '', 'fixture', {})
    learn_session.append_event(directory, session, 'evidence_viewed', 'evidence_identity', {}, 'fixture', refs)
    learn_cli._show_evidence(directory)
    output = capsys.readouterr().out
    assert 'fixture evidence' in output
    assert 'provenance=fixture' in output
    assert 'Limitation:' in output


def test_completed_session_resume_does_not_duplicate_completion(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    session, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    learn_session.append_event(directory, session, 'step_advanced', 'transfer_reflection',
                               {'from': 'transfer_reflection', 'to': 'end'}, 'derived')
    learn_session.append_event(directory, session, 'session_completed', 'end', {}, 'derived')
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    session, events = learn_session.load_session(directory)
    assert len([event for event in events if event['type'] == 'session_completed']) == 1
    assert learn_session.report_markdown(session, events, scenario) == learn_session.report_markdown(session, events, scenario)


@pytest.mark.parametrize(('scenario_id', 'answers', 'expected_operations'), [
    ('iam-policy-investigation', [
        'boundary', 'Initial boundary hypothesis; inspect the exact policy.',
        'identity', 'Identity evidence suggests a grant; boundary evidence remains relevant.',
        'resource-principal', 'The resource names the role; now compare the boundary and model.',
        'Boundary denies the restricted key; the resource grant does not remove that explicit deny.',
        'The public key should no longer match the restricted-prefix deny; all other policies stay fixed.',
        'The model changes after the resource change; this is not live authorization evidence.',
        'boundary-policy', 'Inspect the exact boundary and session principal distinction.',
    ], ['iam_policy_evidence', 'iam_policy_evidence', 'iam_key_perturbation']),
    ('vpc-network-path-investigation', [
        'return-path', 'The inter-subnet return path may fail while external egress uses another route.',
        'return-path', 'The model may show distinct forward and return decisions for the two flows.',
        'authorization', 'No service response or policy evidence is supplied; authorization remains unknown.',
        'Route association, stateful SGs, stateless NACLs, egress and cost are distinct layers.',
        'Adding only the private outbound reply-port rule should change P2, not P1.',
        'The modeled P2 path changes; service authorization and live reachability remain unknown.',
        'associations', 'Compare the workload subnets, route-table associations and S3 prefix-list route.',
    ], ['vpc_path_evidence', 'vpc_path_evidence', 'vpc_return_rule_perturbation']),
])
def test_guided_sessions_gate_predictions_and_run_offline_only(
        tmp_path, monkeypatch, scenario_id, answers, expected_operations):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    scenario, path = learn_cli._resolve_scenario(REPO_ROOT, scenario_id)
    _, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)

    def forbidden(*args, **kwargs):
        raise AssertionError('offline investigation must not start a subprocess')

    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    iter_answers = iter(answers)
    monkeypatch.setattr('builtins.input', lambda _: next(iter_answers))
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'completed'
    types = [event['type'] for event in events]
    first_prediction = types.index('prediction_committed')
    first_evidence = types.index('evidence_viewed')
    assert first_prediction < first_evidence
    operation_events = [event for event in events if event['type'] == 'operation_completed']
    assert [event['payload']['operation'] for event in operation_events] == expected_operations
    perturbation_prediction = next(i for i, event in enumerate(events)
                                   if event['type'] == 'reflection_recorded'
                                   and event['step'] == 'perturbation_prediction')
    perturbation_result = next(i for i, event in enumerate(events)
                               if event['type'] == 'operation_completed'
                               and event['payload']['operation'].endswith('_perturbation'))
    assert perturbation_prediction < perturbation_result
    assert directory.parent.parent == tmp_path / 'external' / 'labs'
    report = learn_session.report_markdown(session, events, scenario)
    assert 'expected:' not in report.lower()
    assert 'why:' not in report.lower()


@pytest.mark.parametrize(('scenario_id', 'evidence_choice'), [
    ('iam-policy-investigation', 'identity'),
    ('iam-policy-investigation', 'boundary-session'),
    ('iam-policy-investigation', 'resource-principal'),
    ('iam-policy-investigation', 'model'),
    ('vpc-network-path-investigation', 'routing'),
    ('vpc-network-path-investigation', 'return-path'),
    ('vpc-network-path-investigation', 'service-path'),
    ('vpc-network-path-investigation', 'authorization'),
    ('vpc-network-path-investigation', 'cost'),
])
def test_investigation_gates_require_nonblank_commitment_and_allow_card_repeats(
        tmp_path, monkeypatch, scenario_id, evidence_choice):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    scenario, path = learn_cli._resolve_scenario(REPO_ROOT, scenario_id)
    _, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    valid_prediction = scenario['steps']['observe_brief']['options'][0]['id']
    valid_transfer = scenario['steps']['transfer']['options'][0]['id']
    answers = iter([
        valid_prediction,
        '   ', 'evidence', 'Initial causal hypothesis with a discriminator and falsifier.',
        evidence_choice, 'Interpret the first selected card and state what to inspect next.',
        evidence_choice, 'Synthesize both evidence requests and state one limitation.',
        '   ', 'evidence', 'Predict the controlled change and identify what stays fixed.',
        'Explain the modeled change and its limits.',
        valid_transfer, 'Explain why that transfer test discriminates and name an unknown.',
    ])
    output = StringIO()
    adapter = learn_cli.learn_adapters.run_adapter
    evidence_outputs = []
    operation_calls = []

    def checked_adapter(operation, active_scenario, **kwargs):
        events = learn_session.replay_events(directory)
        visible = output.getvalue()
        if operation in ('iam_policy_evidence', 'vpc_path_evidence'):
            rationale = next((event for event in events if event.get('step') == 'initial_rationale'
                              and event.get('type') == 'reflection_recorded'), None)
            assert rationale is not None and rationale['payload']['text'].strip()
            assert kwargs['evidence_choice'] == evidence_choice
            if not evidence_outputs:
                assert 'No evidence has been revealed yet.' in visible
                assert 'Evidence class:' not in visible
            evidence_outputs.append(kwargs['evidence_choice'])
        elif operation in ('iam_key_perturbation', 'vpc_return_rule_perturbation'):
            prediction = next((event for event in events
                               if event.get('step') == 'perturbation_prediction'
                               and event.get('type') == 'reflection_recorded'), None)
            assert prediction is not None and prediction['payload']['text'].strip()
            assert 'Controlled fixture change:' not in visible
            assert 'Baseline modeled decision:' not in visible
            assert 'Baseline modeled paths:' not in visible
        operation_calls.append(operation)
        return adapter(operation, active_scenario, **kwargs)

    def read_input(_prompt):
        return next(answers)

    monkeypatch.setattr(
        subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('offline flow spawned a subprocess'))
    monkeypatch.setattr('builtins.input', read_input)
    monkeypatch.setattr(learn_cli.learn_adapters, 'run_adapter', checked_adapter)
    with redirect_stdout(output):
        assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0

    session, events = learn_session.load_session(directory)
    assert session['status'] == 'completed'
    assert evidence_outputs == [evidence_choice, evidence_choice]
    if scenario_id == 'iam-policy-investigation':
        expected_operations = ['iam_policy_evidence', 'iam_policy_evidence', 'iam_key_perturbation']
    else:
        expected_operations = ['vpc_path_evidence', 'vpc_path_evidence', 'vpc_return_rule_perturbation']
    assert operation_calls == expected_operations
    assert 'Controlled fixture change:' in output.getvalue()
    evidence_events = [event for event in events if event['type'] == 'evidence_viewed']
    assert len(evidence_events) == 3


def test_offline_investigation_never_starts_a_subprocess(tmp_path, monkeypatch):
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    path = learn_cli.fixture_scenario_path(REPO_ROOT)
    scenario = learn_schema.load_scenario(path)
    _, directory = learn_session.create_session(REPO_ROOT, scenario['id'], path, None, None, True)
    def forbidden(*args, **kwargs):
        raise AssertionError('offline investigation must not start a subprocess')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    answers = iter(['identity', 'identity-missing', 'boundary', 'Revised hypothesis.',
                    'change-resource', 'The changed resource is allowed.', 'simulate-request',
                    'Inspect the exact request; this remains a model.'])
    monkeypatch.setattr('builtins.input', lambda _: next(answers))
    assert learn_cli.run_interactive(REPO_ROOT, directory, scenario) == 0
    session, events = learn_session.load_session(directory)
    assert session['status'] == 'completed'
    kinds = [event['type'] for event in events]
    assert kinds.index('prediction_committed') < kinds.index('evidence_viewed')
