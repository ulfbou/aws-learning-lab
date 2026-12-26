"""Mocked acceptance tests for Phase 2 AWS CLI adapters. No live AWS calls."""
from __future__ import annotations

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
    calls = []

    def executor(argv, **kwargs):
        calls.append((argv, kwargs))
        if 'get-caller-identity' in argv:
            return MockCompleted(json.dumps({'UserId': 'AIDAEXAMPLE', 'Account': '111122223333',
                                             'Arn': 'arn:aws:iam::111122223333:user/lab'}))
        return MockCompleted(json.dumps({'Role': {'RoleName': 'deploy'}}))

    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1',
        executor=executor, expected_account_id='111122223333', timeout=17)

    assert len(calls) == 2
    assert all(call[1]['shell'] is False for call in calls)
    assert all(call[1]['timeout'] == 17 for call in calls)
    assert calls[0][0] == ['aws', 'sts', 'get-caller-identity', '--profile', 'lab-profile',
                           '--region', 'eu-north-1', '--output', 'json']
    assert calls[1][0][0:4] == ['aws', 'iam', 'get-role', '--role-name']
    assert result.preflight.exit_code == 0
    assert result.operation is not None and result.operation.exit_code == 0
    assert result.preflight.provenance == 'aws_simulated'
    assert result.operation.provenance == 'aws_simulated'
    assert result.preflight.account_fingerprint is not None


def test_mocked_access_denied_preserves_stderr_and_blocks_target():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        if 'get-caller-identity' in argv:
            return MockCompleted(json.dumps({'UserId': 'AIDAEXAMPLE',
                                             'Account': '111122223333',
                                             'Arn': 'arn:aws:iam::111122223333:user/lab'}), '', 0)
        return MockCompleted('', 'An error occurred (AccessDenied)', 254)

    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1', executor=executor,
        expected_account_id='111122223333')
    assert len(calls) == 2
    assert result.operation is not None
    assert result.operation.exit_code == 254
    assert 'AccessDenied' in result.operation.stderr
    assert 'only that the attempted API call' in '\n'.join(result.operation.limitations)


def test_preflight_failure_has_no_target_call_and_no_fallback_identity():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        return MockCompleted('', 'ExpiredToken: session is expired', 255)

    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, 'lab-profile', 'eu-north-1', executor=executor,
        expected_account_id='111122223333')
    assert len(calls) == 1
    assert calls[0][2] == 'get-caller-identity'
    assert result.operation is None
    assert result.preflight.account_fingerprint is None


def test_timeout_and_oserror_create_separate_streams_and_error_class(tmp_path):
    def timed_out(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs['timeout'], output=b'partial output', stderr=b'timed out')

    timeout_result = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, None, None, executor=timed_out,
        expected_account_id='111122223333')
    assert timeout_result.preflight.timeout is True
    assert timeout_result.preflight.error_class == 'timeout'
    assert timeout_result.preflight.stdout == 'partial output'
    assert timeout_result.preflight.stderr == 'timed out'

    def unavailable(argv, **kwargs):
        raise FileNotFoundError('aws executable not found')

    unavailable_result = aws_adapters.execute_mocked(
        'sts.get_caller_identity', {}, None, None, executor=unavailable,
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
    assert '<redacted>' in stdout
    assert '111122223333' not in stdout
    assert 'AKIA1234567890ABCDEF' not in stdout
    assert stderr == 'secret'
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
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1',
                             executor=executor, allow_live=False,
                             expected_account_id='111122223333')
    assert calls == []


def test_expected_account_required_before_any_executor_call():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        return MockCompleted('{}', '', 0)

    with pytest.raises(aws_adapters.AwsAdapterError, match='expected_account_id is required'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1',
                             executor=executor, allow_live=True)
    assert calls == []


def test_complete_sts_and_account_mismatch_block_target():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        if 'get-caller-identity' in argv:
            return MockCompleted(json.dumps({'Account': '999988887777',
                                             'Arn': 'arn:aws:iam::999988887777:user/wrong',
                                             'UserId': 'AIDAEXAMPLE'}), '', 0)
        return MockCompleted(json.dumps({'Role': {'RoleName': 'deploy'}}), '', 0)

    result = aws_adapters.execute_mocked(
        'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1', executor=executor,
        expected_account_id='111122223333')
    assert len(calls) == 1
    assert result.operation is None
    assert 'does not match' in '\n'.join(result.preflight.limitations)


def test_incomplete_sts_blocks_target_and_credentials_are_rejected():
    for stdout in (
        json.dumps({'Account': '111122223333', 'Arn': 'arn:aws:iam::111122223333:user/lab'}),
        json.dumps({'Account': '111122223333', 'Arn': 'arn:aws:iam::111122223333:user/lab',
                    'UserId': 'AIDAEXAMPLE', 'Credentials': {'AccessKeyId': 'AKIA1234567890ABCDE'}}),
    ):
        calls = []

        def executor(argv, **kwargs):
            calls.append(argv)
            return MockCompleted(stdout, '', 0)

        result = aws_adapters.execute_mocked(
            'iam.get_role', {'role_name': 'deploy'}, None, 'eu-north-1', executor=executor,
            expected_account_id='111122223333')
        assert len(calls) == 1
        assert result.operation is None


def test_invalid_target_parameters_precede_preflight():
    calls = []

    def executor(argv, **kwargs):
        calls.append(argv)
        return MockCompleted('{}', '', 0)

    with pytest.raises(aws_adapters.AwsAdapterError, match='invalid IAM role name'):
        aws_adapters.execute_mocked('iam.get_role', {'role_name': 'bad;rm'}, None, 'eu-north-1',
                                    executor=executor, expected_account_id='111122223333')
    assert calls == []


def test_sensitive_argv_and_output_never_persist():
    argv = ['aws', 'iam', 'simulate-principal-policy',
            '--policy-source-arn', 'arn:aws:iam::111122223333:role/deploy',
            '--action-names', 's3:PutObject', '--resource-arns', 'arn:aws:s3:::private/*',
            '--profile', 'lab-profile', '--region', 'eu-north-1', '--output', 'json']
    sanitized = aws_adapters.sanitized_argv(argv)
    assert '111122223333' not in json.dumps(sanitized)
    assert 'arn:aws:' not in json.dumps(sanitized)
    assert 'lab-profile' not in json.dumps(sanitized)


def test_no_executor_or_live_fallback():
    with pytest.raises(aws_adapters.AwsAdapterError, match='prohibited when allow_live=False'):
        aws_adapters.execute('iam.get_role', {'role_name': 'deploy'}, None, None)
