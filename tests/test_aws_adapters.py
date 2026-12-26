"""Mocked AWS CLI adapter behavior. No live AWS calls."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import LIB_PYTHON

sys.path.insert(0, str(LIB_PYTHON))
import aws_adapters


class MockCompleted:
    def __init__(self, stdout='', stderr='', returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_allowlist_and_fixed_argv():
    argv = aws_adapters.fixed_argv(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1')
    assert argv == ['aws', 'iam', 'get-role', '--role-name', 'deploy',
                    '--profile', 'lab-profile', '--region', 'eu-north-1', '--output', 'json']
    assert 'get-caller-identity' in aws_adapters.fixed_argv(
        'sts.get_caller_identity', {}, 'lab-profile', 'eu-north-1')
    with pytest.raises(aws_adapters.AwsAdapterError, match='not allowlisted'):
        aws_adapters.fixed_argv('iam.create_role', {}, None, None)


def test_typed_parameters_reject_shell_and_unsafe_values():
    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid IAM role name'):
        aws_adapters.fixed_argv('iam.get_role', {'role_name': 'deploy; touch bad'}, None, None)
    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid AWS profile'):
        aws_adapters.fixed_argv('sts.get_caller_identity', {}, '--debug', None)
    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid AWS Region'):
        aws_adapters.fixed_argv('sts.get_caller_identity', {}, None, 'eu;rm')


def test_mocked_success_preflight_then_operation_shell_false():
    identity = json.dumps({'UserId': 'AIDAEXAMPLE', 'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab'})
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': identity}, {'stdout': '{"Role": {"RoleName": "deploy"}}'}),
        expected_account_id='111122223333', timeout=17)
    assert result.preflight.exit_code == 0
    assert result.operation is not None and result.operation.exit_code == 0
    assert result.preflight.provenance == 'aws_simulated'
    assert result.operation.provenance == 'aws_simulated'
    assert result.preflight.account_fingerprint is not None
    assert result.preflight.raw_stdout is None
    assert result.operation.raw_stdout is None


def test_mocked_access_denied_preserves_stderr_and_blocks_target():
    identity = json.dumps({'UserId': 'AIDAEXAMPLE', 'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab'})
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1',
        executor=({'stdout': identity}, {'stderr': 'An error occurred (AccessDenied)', 'returncode': 254}),
        expected_account_id='111122223333')
    assert result.operation is not None
    assert result.operation.exit_code == 254
    assert 'AccessDenied' in result.operation.stderr
    assert 'only that the attempted API call' in '\n'.join(result.operation.limitations)


def test_preflight_failure_has_no_target_call_and_no_fallback_identity():
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stderr': 'ExpiredToken: session is expired', 'returncode': 255},),
        expected_account_id='111122223333')
    assert result.operation is None
    assert result.preflight.account_fingerprint is None
    assert result.preflight.provenance == 'aws_simulated'


def test_timeout_and_oserror_create_separate_streams_and_error_class(tmp_path):
    timeout_result = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, None, None,
        executor=({'error': 'timeout', 'stdout': 'partial output', 'stderr': 'timed out'},),
        expected_account_id='111122223333')
    assert timeout_result.preflight.timeout is True
    assert timeout_result.preflight.error_class == 'timeout'
    assert timeout_result.preflight.stdout == 'partial output'
    assert timeout_result.preflight.stderr == 'timed out'
    assert timeout_result.preflight.provenance == 'aws_simulated'

    unavailable_result = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, None, None,
        executor=({'error': 'FileNotFoundError', 'stderr': 'aws executable not found'},),
        expected_account_id='111122223333')
    assert unavailable_result.preflight.exit_code is None
    assert unavailable_result.preflight.error_class == 'FileNotFoundError'


def test_redaction_and_external_evidence_hashes(tmp_path):
    evidence = aws_adapters.CommandEvidence(
        operation='sts.get_caller_identity', argv=['aws', 'sts', 'get-caller-identity'],
        stdout='Account=111122223333 aws_session_token=secret-token AKIA1234567890ABCDEF',
        stderr='secret', exit_code=0, timeout=False, error_class=None,
        started_at='2026-12-26T00:00:00Z', ended_at='2026-12-26T00:00:01Z',
        stdout_sha256='unused', stderr_sha256='unused', provenance='aws_simulated',
        account_fingerprint='fingerprint', region='eu-north-1',
        limitations=['mock only'],
    )
    directory = tmp_path / 'session'
    refs = aws_adapters.save_evidence(directory, 'event-1', evidence)
    assert len(refs) == 3
    stdout = (directory / 'evidence' / 'event-1.sts.get_caller_identity.stdout.txt').read_text()
    stderr = (directory / 'evidence' / 'event-1.sts.get_caller_identity.stderr.txt').read_text()
    meta = json.loads((directory / 'evidence' / 'event-1.sts.get_caller_identity.meta.json').read_text())
    assert 'identity_preflight' in stdout
    assert '111122223333' not in stdout
    assert 'AKIA1234567890ABCDEF' not in stdout
    assert stderr == 'Success\n'
    assert 'secret' not in stderr
    assert meta['redacted'] is True
    assert meta['exit_code'] == 0
    assert meta['account_fingerprint'] == 'fingerprint'


def test_simulate_commands_are_fixed_and_no_shell_is_exposed():
    principal = aws_adapters.fixed_argv(
        'iam.simulate_principal',
        {'policy_source_arn': 'arn:aws:iam::111122223333:role/deploy',
         'action_names': ['s3:PutObject'], 'resource_arns': ['arn:aws:s3:::team-artifacts/*']},
        'lab-profile', 'eu-north-1')
    assert principal.count('--action-names') == 1
    assert '--policy-source-arn' in principal

    custom = aws_adapters.fixed_argv(
        'iam.simulate_custom',
        {'caller_arn': 'arn:aws:iam::111122223333:user/app',
         'action_names': ['s3:PutObject'], 'resource_arns': ['arn:aws:s3:::team-artifacts/*'],
         'policy_document': {'Version': '2012-10-17', 'Statement': []}},
        None, 'eu-north-1')
    assert '--policy-input-list' in custom
    assert '--caller-arn' in custom


def test_allow_live_false_never_invokes_executor():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        return MockCompleted('{}', '', 0)

    with pytest.raises(aws_adapters.AwsAdapterError, match='prohibited when allow_live=False'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
                             executor=executor, allow_live=False,
                             expected_account_id='111122223333')
    assert calls == []


def test_expected_account_required_before_any_executor_call():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        return MockCompleted('{}', '', 0)

    with pytest.raises(aws_adapters.AwsAdapterError, match='expected_account_id is required'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
                             executor=executor, allow_live=True)
    assert calls == []


def test_complete_sts_and_account_mismatch_block_target():
    identity = json.dumps({'Account': '999988887777',
                           'Arn': 'arn:aws:iam::999988887777:user/wrong', 'UserId': 'AIDAEXAMPLE'})
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1',
        executor=({'stdout': identity},), expected_account_id='111122223333')
    assert result.operation is None
    assert 'does not match' in '\n'.join(result.preflight.limitations)


def test_incomplete_sts_blocks_target_and_credentials_are_rejected():
    for stdout in (
        json.dumps({'Account': '111122223333', 'Arn': 'arn:aws:iam::111122223333:user/lab'}),
        json.dumps({'Account': '111122223333', 'Arn': 'arn:aws:iam::111122223333:user/lab',
                    'UserId': 'AIDAEXAMPLE', 'Credentials': {'AccessKeyId': 'AKIA1234567890ABCDE'}}),
    ):
        result = aws_adapters.execute_mocked(
            'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1', executor=({'stdout': stdout},),
            expected_account_id='111122223333')
        assert result.operation is None
        assert result.preflight.provenance == 'aws_simulated'


def test_invalid_target_parameters_precede_preflight():
    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid IAM role name'):
        aws_adapters.execute_mocked('iam.get_role', {'role_name': 'bad;rm'}, None, 'eu-north-1',
                                    executor=({'stdout': '{}'},), expected_account_id='111122223333')


def test_sensitive_argv_and_output_never_persist():
    argv = ['aws', 'iam', 'simulate-principal-policy',
            '--policy-source-arn', 'arn:aws:iam::111122223333:role/deploy',
            '--action-names', 's3:PutObject', '--resource-arns', 'arn:aws:s3:::private/*',
            '--profile', 'lab-profile', '--region', 'eu-north-1', '--output', 'json']
    sanitized = aws_adapters.sanitized_argv(argv)
    assert '111122223333' not in json.dumps(sanitized)
    assert 'arn:aws:' not in json.dumps(sanitized)
    assert 'lab-profile' not in json.dumps(sanitized)


def test_live_profile_region_and_cost_gates():
    def executor(*args, **kwargs):
        raise AssertionError('blocked live executor must not run')

    for profile, region, cost in ((None, 'eu-north-1', True), ('lab-profile', None, True),
                                  ('lab-profile', 'eu-north-1', False)):
        with pytest.raises(aws_adapters.AwsAdapterError):
            aws_adapters.execute('sts.get_caller_identity', {}, profile, region,
                                 executor=executor, allow_live=True,
                                 expected_account_id='111122223333', cost_authorized=cost)


def test_bounded_output_and_failure_classification():
    timeout = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, 'lab-profile', 'eu-north-1',
        executor=({'error': 'timeout', 'stdout': 'x' * 5000, 'stderr': 'timed out'},),
        expected_account_id='111122223333', max_output_bytes=1024)
    assert timeout.preflight.timeout is True
    assert timeout.preflight.error_class == 'timeout'
    assert 'Timeout' in timeout.preflight.limitations[-1]

    denied = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': json.dumps({'Account': '111122223333',
                                         'Arn': 'arn:aws:iam::111122223333:user/lab',
                                         'UserId': 'AIDAEXAMPLE'})},
                  {'stderr': 'AccessDenied: not authorized', 'returncode': 254}),
        expected_account_id='111122223333')
    assert denied.operation is not None
    assert 'AccessDenied' in denied.operation.limitations[-1]


def test_mocked_result_persists_in_learner_session(tmp_path, monkeypatch):
    from conftest import LIB_PYTHON
    sys.path.insert(0, str(LIB_PYTHON))
    import learn_session
    monkeypatch.setenv('COLLAB_DOWNLOAD', str(tmp_path / 'external'))
    directory = tmp_path / 'session'
    directory.mkdir()
    (directory / 'evidence').mkdir()
    (directory / 'events.jsonl').touch()
    session = {'session_id': 'test', 'selected_profile': 'lab-profile', 'selected_region': 'eu-north-1'}
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': identity}, {'stdout': '{}'}),
        expected_account_id='111122223333')
    events = learn_session.record_aws_adapter_result(directory, session, 'aws_evidence', result)
    assert any(e['type'] == 'operation_completed' for e in events)
    assert any(e['type'] == 'evidence_viewed' for e in events)


def test_bounded_executor_timeout_and_cancellation_cleanup():
    executor = aws_adapters.bounded_subprocess_executor(1024)
    with pytest.raises(subprocess.TimeoutExpired):
        executor([sys.executable, '-c', 'import time; time.sleep(2)'], timeout=0.05)

    cancel = __import__('threading').Event()
    cancel.set()
    executor = aws_adapters.bounded_subprocess_executor(1024, cancel)
    with pytest.raises(subprocess.TimeoutExpired):
        executor([sys.executable, '-c', 'import time; time.sleep(2)'], timeout=5)


def test_allowlist_is_separate_from_documented_cost_assurance(monkeypatch):
    assert 'iam.get_role' in aws_adapters.ALLOWED_OPERATIONS
    monkeypatch.delitem(aws_adapters.OPERATION_COST_ASSURANCE, 'iam.get_role')
    with pytest.raises(aws_adapters.AwsAdapterError, match='cost assurance'):
        aws_adapters.operation_cost_assurance('iam.get_role')


def test_bounded_subprocess_executor_caps_output_during_capture():
    executor = aws_adapters.bounded_subprocess_executor(1024)
    completed = executor([sys.executable, '-c', 'import sys; sys.stdout.write("x" * 10000); sys.stderr.write("y" * 10000)'],
                         timeout=5)
    assert len(completed.stdout.encode('utf-8')) < 5000
    assert len(completed.stderr.encode('utf-8')) < 5000
    assert 'truncated at execution limit' in completed.stdout
    assert 'truncated at execution limit' in completed.stderr


def test_operation_persistence_does_not_include_raw_sensitive_output(tmp_path):
    evidence = aws_adapters.CommandEvidence(
        operation='iam.get_role', argv=['aws', 'iam', 'get-role', '--role-name', 'deploy'],
        stdout=json.dumps({'SecretAccessKey': 'synth-secret', 'Role': {'Arn': 'arn:aws:iam::111122223333:role/deploy'}}),
        stderr='AccessDenied synthetic-secret 111122223333', exit_code=254, timeout=False,
        error_class=None, started_at='2026-01-01T00:00:00Z', ended_at='2026-01-01T00:00:01Z',
        stdout_sha256='unused', stderr_sha256='unused', provenance='aws_simulated',
        limitations=['mock only'], redacted=False)
    refs = aws_adapters.save_evidence(tmp_path, 'operation-event', evidence)
    stdout = (tmp_path / refs[0]).read_text(encoding='utf-8')
    stderr = (tmp_path / refs[1]).read_text(encoding='utf-8')
    assert 'synth-secret' not in stdout
    assert '111122223333' not in stdout
    assert stderr == 'AccessDenied\n'
    assert 'synth-secret' not in stderr
    assert '111122223333' not in stderr


def test_allowlisted_iam_read_uses_internal_bounded_shell_false_executor(monkeypatch):
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    invocations = []

    class Process:
        returncode = 0

        def __init__(self, stdout):
            self.stdout = io.BytesIO(stdout.encode())
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

    def popen(argv, **kwargs):
        invocations.append((argv, kwargs))
        output = identity if argv[1:3] == ['sts', 'get-caller-identity'] else '{}'
        return Process(output)

    monkeypatch.setattr(aws_adapters.subprocess, 'Popen', popen)
    result = aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, 'lab-profile',
                                  'eu-north-1', allow_live=True,
                                  expected_account_id='111122223333', cost_authorized=True)
    assert result.operation is not None and result.operation.exit_code == 0
    assert [call[0][1:3] for call in invocations] == [
        ['sts', 'get-caller-identity'], ['iam', 'get-role']]
    assert all(call[1]['shell'] is False for call in invocations)


def test_forged_executor_attributes_cannot_bypass_internal_executor_control():
    calls = []

    def injected(argv, **kwargs):
        calls.append(argv)
        raise AssertionError('forged executor must not run')

    injected._bounded_shell_false = True
    injected._bounded_output_limit = aws_adapters.DEFAULT_MAX_OUTPUT_BYTES
    with pytest.raises(aws_adapters.AwsAdapterError, match='caller-supplied executors are prohibited'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
                             executor=injected, allow_live=True,
                             expected_account_id='111122223333', cost_authorized=True)
    assert calls == []


@pytest.mark.parametrize('operation,api_action', [
    ('ec2.describe_vpcs', 'Vpcs'),
    ('ec2.describe_subnets', 'Subnets'),
    ('ec2.describe_route_tables', 'RouteTables'),
    ('ec2.describe_security_groups', 'SecurityGroups'),
    ('ec2.describe_network_acls', 'NetworkAcls'),
    ('ec2.describe_vpc_endpoints', 'VpcEndpoints'),
])
def test_ec2_describe_cost_assurance_has_operation_specific_evidence(operation, api_action):
    assurance = aws_adapters.operation_cost_assurance(operation)
    assert assurance['status'] == 'documented_zero_incremental_cost'
    assert assurance['assessment_date'] == '2026-12-26'
    assert f'API_Describe{api_action}.html' in assurance['source']
    assert 'https://aws.amazon.com/ec2/pricing/' in assurance['source']
    assert 'https://aws.amazon.com/vpc/pricing/' in assurance['source']
    assert 'duplicate CloudTrail' in assurance['limitations']


def test_cost_assurance_accepts_all_allowlisted_ec2_describes_and_fails_closed(monkeypatch):
    operations = {
        'ec2.describe_vpcs', 'ec2.describe_subnets', 'ec2.describe_route_tables',
        'ec2.describe_security_groups', 'ec2.describe_network_acls', 'ec2.describe_vpc_endpoints',
    }
    assert operations <= aws_adapters.ALLOWED_OPERATIONS
    for operation in operations:
        assert aws_adapters.operation_cost_assurance(operation)['status'] == 'documented_zero_incremental_cost'
    monkeypatch.delitem(aws_adapters.OPERATION_COST_ASSURANCE, 'ec2.describe_vpcs')
    with pytest.raises(aws_adapters.AwsAdapterError, match='cost assurance'):
        aws_adapters.operation_cost_assurance('ec2.describe_vpcs')
    monkeypatch.setitem(aws_adapters.OPERATION_COST_ASSURANCE, 'ec2.describe_vpcs',
                       {'status': 'conditional', 'source': 'unverified'})
    with pytest.raises(aws_adapters.AwsAdapterError, match='cost assurance'):
        aws_adapters.operation_cost_assurance('ec2.describe_vpcs')


@pytest.mark.parametrize('operation', [
    'ec2.describe_vpcs',
    'ec2.describe_subnets',
    'ec2.describe_route_tables',
    'ec2.describe_security_groups',
    'ec2.describe_network_acls',
    'ec2.describe_vpc_endpoints',
])
def test_mocked_ec2_describes_accept_only_the_existing_read_allowlist(operation):
    identity = json.dumps({'Account': '111122223333',
                           'Arn': 'arn:aws:iam::111122223333:user/lab', 'UserId': 'AIDAEXAMPLE'})
    result = aws_adapters.execute_mocked(
        operation, {'vpc_id': 'vpc-0123456789abcdef0'}, 'lab-profile', 'eu-north-1',
        executor=({'stdout': identity}, {'stdout': '{}'}), expected_account_id='111122223333')
    assert result.operation is not None and result.operation.operation == operation
    assert result.allowed_live is False


def test_existing_iam_cost_assurance_remains_documented():
    assert 'iam.get_role' in aws_adapters.ALLOWED_OPERATIONS
    assurance = aws_adapters.operation_cost_assurance('iam.get_role')
    assert assurance['status'] == 'documented_zero_incremental_cost'
    assert assurance['source'] == 'https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html'
    assert 'additional charge' in assurance['assurance']
    assert aws_adapters.operation_cost_assurance('sts.get_caller_identity')['status'] == 'documented_zero_incremental_cost'


def test_scp_error_is_classified_before_access_denied():
    assert aws_adapters.classify_aws_error(
        'AccessDenied: explicit deny from service control policy', 254, None) == 'SCPOrOrganizationRestriction'


def test_no_executor_or_live_fallback():
    with pytest.raises(aws_adapters.AwsAdapterError, match='prohibited when allow_live=False'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, None, None)
