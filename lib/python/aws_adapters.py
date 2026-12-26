"""Phase 2 code-owned, allowlisted AWS CLI adapters.

This module performs no AWS call unless a caller explicitly enables live mode
and supplies an executor. Mocked execution accepts prerecorded responses only;
no live mode is used by the interactive CLI.
"""
from __future__ import annotations

import hashlib
import json
import re
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

ALLOWED_OPERATIONS = frozenset({
    'sts.get_caller_identity',
    'ec2.describe_vpcs',
    'ec2.describe_subnets',
    'ec2.describe_route_tables',
    'ec2.describe_security_groups',
    'ec2.describe_network_acls',
    'ec2.describe_vpc_endpoints',
    'iam.get_role',
    'iam.list_attached_role_policies',
    'iam.get_policy_version',
    'iam.get_role_policy',
    'iam.simulate_principal',
    'iam.simulate_custom',
})

ROLE_NAME = re.compile(r'^[A-Za-z0-9+=,.@_-]{1,64}$')
POLICY_NAME = re.compile(r'^[A-Za-z0-9+=,.@_-]{1,128}$')
ARN = re.compile(r'^arn:[a-z0-9-]+:[a-z0-9-]*:[^:\s]*:[^\s]+$')
REGION = re.compile(r'^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]+$')
PROFILE = re.compile(r'^(?!-)[A-Za-z0-9_.@-]{1,64}$')
IAM_COST_SOURCE = 'https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html'
SIMULATOR_SOURCE = 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html'
EC2_PRICING_SOURCE = 'https://aws.amazon.com/ec2/pricing/'
VPC_PRICING_SOURCE = 'https://aws.amazon.com/vpc/pricing/'
EC2_DESCRIBE_COST_LIMITATIONS = (
    'Assesses the EC2/VPC API request only; it creates no resource and invokes no paid analysis or data processing. '
    'Existing resource charges (including interface endpoints, NAT gateways, paid IPAM tiers, and traffic analysis) '
    'are independent of this read. AWS documents that duplicate CloudTrail management-event trail deliveries can '
    'incur charges; account-specific trail configuration was not inspected, so this is not an account-wide billing guarantee.'
)
OPERATION_COST_ASSURANCE = {
    'ec2.describe_vpcs': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcs.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only VPC inventory request. EC2/VPC pricing identifies charges for provisioned/used resources and analyses, not this DescribeVpcs request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
    'ec2.describe_subnets': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSubnets.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only subnet inventory request. EC2/VPC pricing identifies charges for provisioned/used resources and analyses, not this DescribeSubnets request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
    'ec2.describe_route_tables': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only route-table inventory request. It returns configuration and does not run reachability or network-access analysis; EC2/VPC pricing does not identify a fee for this request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
    'ec2.describe_security_groups': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroups.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only security-group rules inventory request. EC2/VPC pricing identifies charges for provisioned/used resources and analyses, not this DescribeSecurityGroups request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
    'ec2.describe_network_acls': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkAcls.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only network-ACL rules inventory request. EC2/VPC pricing identifies charges for provisioned/used resources and analyses, not this DescribeNetworkAcls request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
    'ec2.describe_vpc_endpoints': {
        'status': 'documented_zero_incremental_cost',
        'source': 'https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcEndpoints.html; ' + EC2_PRICING_SOURCE + '; ' + VPC_PRICING_SOURCE,
        'assessment_date': '2026-12-26',
        'assurance': 'Metadata-only VPC endpoint inventory request; it does not create or use an endpoint. Endpoint hourly and data-processing charges apply to endpoint resources/traffic, not this DescribeVpcEndpoints request.',
        'limitations': EC2_DESCRIBE_COST_LIMITATIONS,
    },
}
OPERATION_COST_ASSURANCE.update({
    'sts.get_caller_identity': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE, 'assurance': 'AWS documents IAM and AWS STS features as offered at no additional charge. This covers the STS identity request only, not services accessed using its credentials.'},
    'iam.get_role': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge; this IAM metadata request does not itself access another AWS service.'},
    'iam.list_attached_role_policies': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge; this IAM metadata request does not itself access another AWS service.'},
    'iam.get_policy_version': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge; this IAM metadata request does not itself access another AWS service.'},
    'iam.get_role_policy': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge; this IAM metadata request does not itself access another AWS service.'},
    'iam.simulate_principal': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE + '; ' + SIMULATOR_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge and states policy simulation does not send a request to another AWS service; simulator limits apply.'},
    'iam.simulate_custom': {'status': 'documented_zero_incremental_cost', 'source': IAM_COST_SOURCE + '; ' + SIMULATOR_SOURCE, 'assurance': 'AWS documents IAM as offered at no additional charge and states policy simulation does not send a request to another AWS service; simulator limits apply.'},
})
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024


class AwsAdapterError(Exception):
    pass


@dataclass
class CommandEvidence:
    operation: str
    argv: list[str]
    stdout: str
    stderr: str
    exit_code: int | None
    timeout: bool
    error_class: str | None
    started_at: str
    ended_at: str
    stdout_sha256: str
    stderr_sha256: str
    provenance: str
    account_fingerprint: str | None = None
    region: str | None = None
    limitations: list[str] = field(default_factory=list)
    raw_stdout: str | None = field(default=None, repr=False)
    redacted: bool = False


@dataclass
class AdapterResult:
    preflight: CommandEvidence
    operation: CommandEvidence | None
    allowed_live: bool


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def operation_cost_assurance(operation: str) -> dict[str, str]:
    if operation not in OPERATION_COST_ASSURANCE:
        raise AwsAdapterError(f'cost assurance is not established for operation: {operation}')
    assurance = OPERATION_COST_ASSURANCE[operation]
    if assurance.get('status') != 'documented_zero_incremental_cost':
        raise AwsAdapterError(f'cost assurance is insufficient for operation: {operation}')
    return assurance


def _validate_profile(profile: str | None) -> list[str]:
    if profile is None:
        return []
    if not isinstance(profile, str) or not PROFILE.fullmatch(profile):
        raise AwsAdapterError('invalid AWS profile')
    return ['--profile', profile]


def _validate_region(region: str | None) -> list[str]:
    if region is None:
        return []
    if not isinstance(region, str) or not REGION.fullmatch(region):
        raise AwsAdapterError('invalid AWS Region')
    return ['--region', region]


def _validate_role(role: Any) -> str:
    if not isinstance(role, str) or not ROLE_NAME.fullmatch(role):
        raise AwsAdapterError('invalid IAM role name')
    return role


def _validate_policy_name(name: Any) -> str:
    if not isinstance(name, str) or not POLICY_NAME.fullmatch(name):
        raise AwsAdapterError('invalid IAM policy name')
    return name


def _validate_arn(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ARN.fullmatch(value):
        raise AwsAdapterError(f'invalid {label}')
    if len(value) > 2048:
        raise AwsAdapterError(f'{label} is too long')
    return value


def _validate_action_names(values: Any) -> list[str]:
    if not isinstance(values, list) or not values or len(values) > 20:
        raise AwsAdapterError('action_names must be a non-empty list of at most 20 actions')
    result = []
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9]+:[A-Za-z0-9*]+', value):
            raise AwsAdapterError('invalid IAM action name')
        result.append(value)
    return result


def _validate_resource_arns(values: Any) -> list[str]:
    if not isinstance(values, list) or not values or len(values) > 20:
        raise AwsAdapterError('resource_arns must be a non-empty list of at most 20 ARNs')
    return [_validate_arn(value, 'resource ARN') for value in values]


def redact(text: str) -> tuple[str, bool]:
    patterns = (
        r'(?i)["\']?(aws_access_key_id|aws_secret_access_key|aws_session_token|accessKeyId|secretAccessKey|sessionToken)["\']?\s*[:=]\s*["\']?[^\s,"\']+["\']?',
        r'(?i)["\']?(Account|UserId|Arn)["\']?\s*:\s*["\'][^"\']+["\']',
        r'(?i)["\']?Account["\']?\s*[:=]\s*["\']?[0-9]{12}["\']?',
        r'arn:[a-z0-9-]+:[a-z0-9-]*:[^:\s]*:[^\s"\']+',
        r'(?:AKIA|ASIA)[0-9A-Z]{16}',
    )
    changed = False
    result = text
    for pattern in patterns:
        updated = re.sub(pattern, '<redacted>', result)
        changed = changed or updated != result
        result = updated
    return result, changed


def fixed_argv(operation: str, parameters: dict[str, Any], profile: str | None,
               region: str | None) -> list[str]:
    if operation not in ALLOWED_OPERATIONS:
        raise AwsAdapterError(f'operation is not allowlisted: {operation}')
    argv = ['aws']
    profile_args = _validate_profile(profile)
    region_args = _validate_region(region)
    common_output = ['--output', 'json']

    if operation == 'sts.get_caller_identity':
        return argv + ['sts', 'get-caller-identity'] + profile_args + region_args + common_output
    if operation.startswith('ec2.'):
        action = operation.split('.', 1)[1].replace('_', '-')
        argv += ['ec2', action]
        vpc_id = parameters.get('vpc_id')
        if vpc_id is not None:
            if not isinstance(vpc_id, str) or not re.fullmatch(r'vpc-[0-9a-f]{8,17}', vpc_id):
                raise AwsAdapterError('invalid VPC ID')
            argv += ['--filters', f'Name=vpc-id,Values={vpc_id}']
        return argv + profile_args + region_args + common_output
    if operation == 'iam.get_role':
        return argv + ['iam', 'get-role', '--role-name', _validate_role(parameters['role_name'])] + profile_args + region_args + common_output
    if operation == 'iam.list_attached_role_policies':
        return argv + ['iam', 'list-attached-role-policies', '--role-name', _validate_role(parameters['role_name'])] + profile_args + region_args + common_output
    if operation == 'iam.get_policy_version':
        arn = _validate_arn(parameters['policy_arn'], 'policy ARN')
        version = parameters['version_id']
        if not isinstance(version, str) or not re.fullmatch(r'v[1-9][0-9]*', version):
            raise AwsAdapterError('invalid policy version ID')
        return argv + ['iam', 'get-policy-version', '--policy-arn', arn, '--version-id', version] + profile_args + region_args + common_output
    if operation == 'iam.get_role_policy':
        return argv + ['iam', 'get-role-policy', '--role-name', _validate_role(parameters['role_name']),
                       '--policy-name', _validate_policy_name(parameters['policy_name'])] + profile_args + region_args + common_output
    if operation in ('iam.simulate_principal', 'iam.simulate_custom'):
        actions = _validate_action_names(parameters['action_names'])
        resources = _validate_resource_arns(parameters['resource_arns'])
        argv += ['iam', 'simulate-principal-policy' if operation == 'iam.simulate_principal' else 'simulate-custom-policy']
        if operation == 'iam.simulate_principal':
            caller = _validate_arn(parameters['policy_source_arn'], 'policy source ARN')
            argv += ['--policy-source-arn', caller]
        else:
            caller = _validate_arn(parameters['caller_arn'], 'caller ARN')
            policy = parameters['policy_document']
            if not isinstance(policy, dict):
                raise AwsAdapterError('policy_document must be a mapping')
            encoded = json.dumps(policy, sort_keys=True, separators=(',', ':'))
            if len(encoded) > 10000:
                raise AwsAdapterError('policy_document is too large')
            argv += ['--policy-input-list', encoded, '--caller-arn', caller]
        argv += ['--action-names', *actions, '--resource-arns', *resources]
        return argv + profile_args + region_args + common_output
    raise AwsAdapterError(f'operation has no fixed argv builder: {operation}')


def validate_sts_identity(stdout: str, expected_account_id: str) -> tuple[str, str]:
    if not re.fullmatch(r'[0-9]{12}', expected_account_id):
        raise AwsAdapterError('expected_account_id must be a 12-digit AWS account ID')
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AwsAdapterError('STS response is not valid JSON') from exc
    if not isinstance(document, dict):
        raise AwsAdapterError('STS response must be a JSON object')
    required = {'Account', 'Arn', 'UserId'}
    missing = required - set(document)
    if missing:
        raise AwsAdapterError(f'STS response is incomplete; missing: {sorted(missing)}')
    account = document['Account']
    arn = document['Arn']
    user_id = document['UserId']
    if not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account):
        raise AwsAdapterError('STS response has an invalid Account')
    if account != expected_account_id:
        raise AwsAdapterError('STS response account does not match the explicitly authorized account')
    if not isinstance(user_id, str) or not user_id or len(user_id) > 256:
        raise AwsAdapterError('STS response has an invalid UserId')
    if not isinstance(arn, str) or not ARN.fullmatch(arn):
        raise AwsAdapterError('STS response has an invalid Arn')
    if f':{account}:' not in arn:
        raise AwsAdapterError('STS Arn does not match the STS account')
    if 'Credentials' in document or 'AccessKeyId' in document or 'SecretAccessKey' in document:
        raise AwsAdapterError('STS response contains prohibited credential fields')
    return account, arn


def sanitized_argv(argv: list[str]) -> list[str]:
    sensitive_options = {'--profile', '--role-name', '--policy-name', '--policy-arn', '--version-id',
                         '--policy-source-arn', '--caller-arn', '--resource-arns', '--action-names',
                         '--policy-input-list'}
    result = []
    index = 0
    while index < len(argv):
        value = argv[index]
        if value in sensitive_options:
            result.append(value)
            if index + 1 < len(argv):
                if value in ('--resource-arns', '--action-names'):
                    index += 1
                    values = []
                    while index < len(argv) and not argv[index].startswith('--'):
                        values.append('<redacted-list>')
                        index += 1
                    result.extend(sorted(set(values), key=str))
                    continue
                result.append('<redacted>')
                index += 2
                continue
        else:
            redacted, changed = redact(value)
            result.append('<redacted>' if changed else value)
        index += 1
    return result


def bounded_subprocess_executor(max_output_bytes: int,
                                 cancel_event: Any | None = None) -> Callable[..., Any]:
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not 1024 <= max_output_bytes <= 10 * 1024 * 1024:
        raise AwsAdapterError('max_output_bytes must be an integer from 1024 to 10485760')

    def execute(argv: list[str], timeout: int = 30, **kwargs: Any) -> subprocess.CompletedProcess:
        try:
            process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       shell=False, bufsize=0)
        except (OSError, subprocess.SubprocessError) as exc:
            raise exc

        captured = {'stdout': bytearray(), 'stderr': bytearray()}
        truncated = {'stdout': False, 'stderr': False}

        def read_stream(stream_name: str, stream: Any) -> None:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                remaining = max_output_bytes - len(captured[stream_name])
                if remaining > 0:
                    captured[stream_name].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated[stream_name] = True

        threads = [
            threading.Thread(target=read_stream, args=('stdout', process.stdout), daemon=True),
            threading.Thread(target=read_stream, args=('stderr', process.stderr), daemon=True),
        ]
        for thread in threads:
            thread.start()

        cancelled = False
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if cancel_event is not None and getattr(cancel_event, 'is_set', lambda: False)():
                cancelled = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.05, remaining))

        timed_out = process.poll() is None and not cancelled and time.monotonic() >= deadline
        if cancelled or timed_out:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)

        for thread in threads:
            thread.join(timeout=1)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

        stdout = bytes(captured['stdout']).decode('utf-8', errors='replace')
        stderr = bytes(captured['stderr']).decode('utf-8', errors='replace')
        if truncated['stdout']:
            stdout += '\n[stdout truncated at execution limit]\n'
        if truncated['stderr']:
            stderr += '\n[stderr truncated at execution limit]\n'

        if cancelled:
            raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr + '\n[cancelled]')
        if timed_out:
            raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)

    return execute


def account_fingerprint(stdout: str) -> str | None:
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict):
        return None
    account = document.get('Account')
    if not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account):
        return None
    return hashlib.sha256(account.encode('utf-8')).hexdigest()


def validate_target_parameters(operation: str, parameters: dict[str, Any]) -> None:
    if not isinstance(parameters, dict):
        raise AwsAdapterError('target parameters must be a mapping')
    required = {
        'sts.get_caller_identity': set(),
        'iam.get_role': {'role_name'},
        'iam.list_attached_role_policies': {'role_name'},
        'iam.get_policy_version': {'policy_arn', 'version_id'},
        'iam.get_role_policy': {'role_name', 'policy_name'},
        'iam.simulate_principal': {'policy_source_arn', 'action_names', 'resource_arns'},
        'iam.simulate_custom': {'caller_arn', 'policy_document', 'action_names', 'resource_arns'},
    }
    if operation not in ALLOWED_OPERATIONS:
        raise AwsAdapterError(f'operation is not allowlisted: {operation}')
    expected = required.get(operation, set())
    allowed = {'vpc_id'} if operation.startswith('ec2.') else expected
    missing = expected - parameters.keys()
    unknown = parameters.keys() - allowed
    if missing or unknown:
        raise AwsAdapterError(f'invalid target parameters: missing={sorted(missing)}, unknown={sorted(unknown)}')
    fixed_argv(operation, parameters, None, None)


def classify_aws_error(stderr: str, exit_code: int | None, error_class: str | None) -> str:
    text = stderr.lower()
    if error_class == 'timeout':
        return 'Timeout'
    if 'expiredtoken' in text or 'session is expired' in text:
        return 'ExpiredSSOOrSessionToken'
    if 'service control policy' in text or 'explicitdeny from scp' in text or 'implicitdeny' in text and 'scp' in text:
        return 'SCPOrOrganizationRestriction'
    if 'accessdenied' in text or 'access denied' in text:
        return 'AccessDenied'
    if 'invalidclienttokenid' in text or 'invalid access key' in text:
        return 'InvalidCredentials'
    if 'throttl' in text:
        return 'Throttling'
    if 'unsupported' in text or 'unsupportedoperation' in text:
        return 'UnsupportedOperation'
    if error_class:
        return error_class
    if exit_code not in (None, 0):
        return 'AWSCLIOrServiceError'
    return 'Success'


def _run_command(argv: list[str], executor: Callable[..., Any], timeout: int,
                 max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES) -> CommandEvidence:
    started = utc_now()
    try:
        completed = executor(argv, capture_output=True, text=True, timeout=timeout, shell=False, check=False)
        stdout = completed.stdout if isinstance(completed.stdout, str) else ''
        stderr = completed.stderr if isinstance(completed.stderr, str) else ''
        exit_code = completed.returncode
        timeout_error = False
        error_class = None
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode('utf-8', errors='replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        stderr = exc.stderr.decode('utf-8', errors='replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        exit_code = None
        timeout_error = True
        error_class = 'timeout'
    except (OSError, subprocess.SubprocessError) as exc:
        stdout = ''
        stderr = str(exc)
        exit_code = None
        timeout_error = False
        error_class = exc.__class__.__name__

    raw_stdout_for_fingerprint = stdout
    stdout_redacted = False
    stderr_redacted = False
    ended = utc_now()
    stdout_bytes = stdout.encode('utf-8')
    stderr_bytes = stderr.encode('utf-8')
    stdout_truncated = len(stdout_bytes) > max_output_bytes
    stderr_truncated = len(stderr_bytes) > max_output_bytes
    if stdout_truncated:
        stdout_bytes = stdout_bytes[:max_output_bytes]
    if stderr_truncated:
        stderr_bytes = stderr_bytes[:max_output_bytes]
    stdout = stdout_bytes.decode('utf-8', errors='replace')
    stderr = stderr_bytes.decode('utf-8', errors='replace')
    return CommandEvidence(
        operation='', argv=sanitized_argv(argv), stdout=stdout, stderr=stderr, exit_code=exit_code,
        timeout=timeout_error, error_class=error_class, started_at=started, ended_at=ended,
        stdout_sha256=hashlib.sha256(stdout_bytes).hexdigest(),
        stderr_sha256=hashlib.sha256(stderr_bytes).hexdigest(),
        raw_stdout=raw_stdout_for_fingerprint,
        redacted=stdout_redacted or stderr_redacted,
        provenance='aws_observed',
        account_fingerprint=account_fingerprint(raw_stdout_for_fingerprint) if argv[1:3] == ['sts', 'get-caller-identity'] else None,
        limitations=['AWS evidence is unavailable unless an authorized live run is separately enabled.',
                     f'Output bounded to {max_output_bytes} bytes per stream; stdout_truncated={stdout_truncated}, stderr_truncated={stderr_truncated}.',
                     f'Failure class: {classify_aws_error(stderr, exit_code, error_class)}.'],
    )


def execute(operation: str, parameters: dict[str, Any], profile: str | None,
            region: str | None, *, executor: Callable[..., Any] | None = None,
            allow_live: bool = False, expected_account_id: str | None = None,
            timeout: int = 30, max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
            cost_authorized: bool = False, cancel_event: Any | None = None,
            request_callback: Callable[..., Any] | None = None,
            completion_callback: Callable[..., Any] | None = None) -> AdapterResult:
    if allow_live is not True:
        raise AwsAdapterError('live AWS execution is prohibited when allow_live=False')
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not 1024 <= max_output_bytes <= 10 * 1024 * 1024:
        raise AwsAdapterError('max_output_bytes must be an integer from 1024 to 10485760')
    if not isinstance(expected_account_id, str) or not re.fullmatch(r'[0-9]{12}', expected_account_id):
        raise AwsAdapterError('expected_account_id is required and must be a 12-digit AWS account ID')
    validate_target_parameters(operation, parameters)
    if executor is not None:
        raise AwsAdapterError('caller-supplied executors are prohibited; live execution uses the internally controlled bounded executor')
    executor = bounded_subprocess_executor(max_output_bytes, cancel_event)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 300:
        raise AwsAdapterError('timeout must be an integer from 1 to 300 seconds')
    if operation not in ALLOWED_OPERATIONS:
        raise AwsAdapterError(f'operation is not allowlisted: {operation}')
    if cost_authorized is not True:
        raise AwsAdapterError('operation-specific zero-incremental-cost assurance is required')
    operation_cost_assurance(operation)
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not 1024 <= max_output_bytes <= 10 * 1024 * 1024:
        raise AwsAdapterError('max_output_bytes must be an integer from 1024 to 10485760')
    if not isinstance(profile, str) or not PROFILE.fullmatch(profile):
        raise AwsAdapterError('explicit AWS profile is required for live execution')
    if not isinstance(region, str) or not REGION.fullmatch(region):
        raise AwsAdapterError('explicit AWS Region is required for live execution')

    preflight_argv = fixed_argv('sts.get_caller_identity', {}, profile, region)
    if request_callback:
        request_callback('sts.get_caller_identity', preflight_argv)
    preflight = _run_command(preflight_argv, executor, timeout, max_output_bytes)
    preflight.operation = 'sts.get_caller_identity'
    preflight.region = region
    if completion_callback:
        completion_callback(preflight)

    if preflight.exit_code != 0:
        preflight.limitations = ['Identity preflight failed; target operation was not invoked.',
                                 'An AWS error proves only that the attempted STS call returned that error.',
                                 f'Failure class: {classify_aws_error(preflight.stderr, preflight.exit_code, preflight.error_class)}.']
        preflight.raw_stdout = None
        return AdapterResult(preflight=preflight, operation=None, allowed_live=True)

    try:
        account, arn = validate_sts_identity(preflight.raw_stdout or '', expected_account_id)
    except AwsAdapterError as exc:
        preflight.limitations = ['STS identity validation failed; target operation was not invoked.', str(exc)]
        preflight.error_class = 'STSIdentityValidationError'
        return AdapterResult(preflight=preflight, operation=None, allowed_live=True)
    finally:
        preflight.raw_stdout = None

    preflight.account_fingerprint = hashlib.sha256(account.encode('utf-8')).hexdigest()
    preflight.limitations = ['Identity preflight completed against the explicitly authorized account.',
                             'STS identity evidence does not authorize the target API operation.']

    operation_argv = fixed_argv(operation, parameters, profile, region)
    if request_callback:
        request_callback(operation, operation_argv)
    operation_evidence = _run_command(operation_argv, executor, timeout, max_output_bytes)
    operation_evidence.operation = operation
    operation_evidence.account_fingerprint = preflight.account_fingerprint
    operation_evidence.region = region
    operation_evidence.raw_stdout = None
    operation_evidence.provenance = 'aws_observed'
    operation_evidence.limitations = ['An AWS error proves only that the attempted API call returned that error.',
                                      'AWS observation does not prove architectural packet or authorization behavior.',
                                      f'Failure class: {classify_aws_error(operation_evidence.stderr, operation_evidence.exit_code, operation_evidence.error_class)}.']
    preflight.provenance = 'aws_observed'
    if completion_callback:
        completion_callback(operation_evidence)
    return AdapterResult(preflight=preflight, operation=operation_evidence, allowed_live=True)


def execute_mocked(operation: str, parameters: dict[str, Any], profile: str | None,
                   region: str | None, *, executor: tuple[dict[str, Any], ...], expected_account_id: str,
                   timeout: int = 30, max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
                   cost_authorized: bool = True,
                   request_callback: Callable[..., Any] | None = None,
                   completion_callback: Callable[..., Any] | None = None) -> AdapterResult:
    """Evaluate prerecorded responses only; callable executors are never accepted."""
    if type(executor) is not tuple or not executor or len(executor) > 2:
        raise AwsAdapterError('mocked execution requires a tuple of one or two response mappings, not an executor')
    for response in executor:
        if (type(response) is not dict or set(response) - {'stdout', 'stderr', 'returncode', 'error'}
                or type(response.get('stdout', '')) is not str or type(response.get('stderr', '')) is not str
                or type(response.get('returncode', 0)) is not int
                or response.get('error') not in (None, 'timeout', 'FileNotFoundError')):
            raise AwsAdapterError('invalid mocked response')
    if not isinstance(expected_account_id, str) or not re.fullmatch(r'[0-9]{12}', expected_account_id):
        raise AwsAdapterError('expected_account_id must be a 12-digit AWS account ID')
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 300:
        raise AwsAdapterError('timeout must be an integer from 1 to 300 seconds')
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not 1024 <= max_output_bytes <= 10 * 1024 * 1024:
        raise AwsAdapterError('max_output_bytes must be an integer from 1024 to 10485760')
    if cost_authorized is not True:
        raise AwsAdapterError('operation-specific zero-incremental-cost assurance is required')
    operation_cost_assurance(operation)
    validate_target_parameters(operation, parameters)
    preflight_argv = fixed_argv('sts.get_caller_identity', {}, profile, region)
    responses = iter(executor)

    def recorded_response(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        try:
            response = next(responses)
        except StopIteration as exc:
            raise AwsAdapterError('missing mocked target response') from exc
        if response.get('error') == 'timeout':
            raise subprocess.TimeoutExpired(argv, timeout, output=response.get('stdout', ''),
                                            stderr=response.get('stderr', ''))
        if response.get('error') == 'FileNotFoundError':
            raise FileNotFoundError(response.get('stderr', 'AWS CLI unavailable'))
        return subprocess.CompletedProcess(argv, response.get('returncode', 0),
                                           response.get('stdout', ''), response.get('stderr', ''))

    if request_callback:
        request_callback('sts.get_caller_identity', preflight_argv)
    preflight = _run_command(preflight_argv, recorded_response, timeout, max_output_bytes)
    preflight.operation = 'sts.get_caller_identity'
    preflight.region = region
    preflight.provenance = 'aws_simulated'
    if completion_callback:
        completion_callback(preflight)
    if preflight.exit_code != 0:
        preflight.limitations = ['Mocked STS preflight failed; target operation was not invoked.',
                                 f'Failure class: {classify_aws_error(preflight.stderr, preflight.exit_code, preflight.error_class)}.']
        preflight.raw_stdout = None
        return AdapterResult(preflight=preflight, operation=None, allowed_live=False)
    try:
        account, _ = validate_sts_identity(preflight.raw_stdout or '', expected_account_id)
    except AwsAdapterError as exc:
        preflight.error_class = 'STSIdentityValidationError'
        preflight.limitations = ['Mocked STS identity validation failed; target operation was not invoked.', str(exc)]
        return AdapterResult(preflight=preflight, operation=None, allowed_live=False)
    finally:
        preflight.raw_stdout = None

    preflight.account_fingerprint = hashlib.sha256(account.encode('utf-8')).hexdigest()
    preflight.limitations = ['Mocked STS preflight only; no live AWS identity was observed.']
    operation_argv = fixed_argv(operation, parameters, profile, region)
    if request_callback:
        request_callback(operation, operation_argv)
    operation_evidence = _run_command(operation_argv, recorded_response, timeout, max_output_bytes)
    operation_evidence.operation = operation
    operation_evidence.account_fingerprint = preflight.account_fingerprint
    operation_evidence.region = region
    operation_evidence.raw_stdout = None
    operation_evidence.provenance = 'aws_simulated'
    if completion_callback:
        completion_callback(operation_evidence)
    operation_evidence.limitations = ['Mocked AWS response only; not a live AWS observation.',
                                      'An AWS error proves only that the attempted API call returned that error.',
                                      'No architectural or authorization conclusion is proved.',
                                      f'Failure class: {classify_aws_error(operation_evidence.stderr, operation_evidence.exit_code, operation_evidence.error_class)}.']
    return AdapterResult(preflight=preflight, operation=operation_evidence, allowed_live=False)


def sanitize_persisted_output(operation: str, stdout: str, stderr: str) -> tuple[str, str, bool]:
    """Persist only an operation-specific allowlist, never arbitrary AWS response fields."""
    changed = bool(stdout or stderr)
    try:
        document = json.loads(stdout) if stdout else None
    except json.JSONDecodeError:
        document = None
    if operation == 'sts.get_caller_identity':
        persisted = {'identity_preflight': 'validated' if isinstance(document, dict) and {'Account', 'Arn', 'UserId'} <= set(document) else 'not-validated'}
    elif operation.startswith('ec2.'):
        counts = {}
        if isinstance(document, dict):
            root_keys = {'ec2.describe_vpcs': 'Vpcs', 'ec2.describe_subnets': 'Subnets',
                         'ec2.describe_route_tables': 'RouteTables', 'ec2.describe_security_groups': 'SecurityGroups',
                         'ec2.describe_network_acls': 'NetworkAcls', 'ec2.describe_vpc_endpoints': 'VpcEndpoints'}
            key = root_keys.get(operation)
            value = document.get(key) if key else None
            if isinstance(value, list):
                counts[key] = len(value)
        persisted = counts
    elif operation == 'iam.get_role':
        persisted = {'role_name': 'present' if isinstance(document, dict) and isinstance(document.get('Role'), dict) else 'unavailable'}
    elif operation == 'iam.list_attached_role_policies':
        persisted = {'policy_count': len(document.get('AttachedPolicies', [])) if isinstance(document, dict) and isinstance(document.get('AttachedPolicies'), list) else 0}
    elif operation == 'iam.get_policy_version':
        persisted = {'policy_version': 'present' if isinstance(document, dict) and isinstance(document.get('PolicyVersion'), dict) else 'unavailable'}
    elif operation == 'iam.get_role_policy':
        persisted = {'role_policy': 'present' if isinstance(document, dict) and isinstance(document.get('PolicyDocument'), dict) else 'unavailable'}
    elif operation in ('iam.simulate_principal', 'iam.simulate_custom'):
        results = document.get('EvaluationResults') if isinstance(document, dict) else None
        persisted = {'evaluation_result_count': len(results) if isinstance(results, list) else 0}
    else:
        persisted = {}
    error_class = classify_aws_error(stderr, None, None)
    stderr_persisted = '' if not stderr else f'{error_class}\n'
    return json.dumps(persisted, sort_keys=True) + '\n', stderr_persisted, changed


def save_evidence(directory: Path, event_id: str, evidence: CommandEvidence) -> list[str]:
    evidence_dir = directory / 'evidence'
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stdout, stderr, changed = sanitize_persisted_output(evidence.operation, evidence.stdout, evidence.stderr)
    prefix = f'{event_id}.{evidence.operation}'
    stdout_path = evidence_dir / f'{prefix}.stdout.txt'
    stderr_path = evidence_dir / f'{prefix}.stderr.txt'
    meta_path = evidence_dir / f'{prefix}.meta.json'
    stdout_path.write_bytes(stdout.encode('utf-8'))
    stderr_path.write_bytes(stderr.encode('utf-8'))
    meta = {
        'event_id': event_id,
        'operation': evidence.operation,
        'argv': sanitized_argv(evidence.argv),
        'started_at': evidence.started_at,
        'ended_at': evidence.ended_at,
        'exit_code': evidence.exit_code,
        'timeout': evidence.timeout,
        'error_class': evidence.error_class,
        'stdout_sha256': hashlib.sha256(stdout.encode('utf-8')).hexdigest(),
        'stderr_sha256': hashlib.sha256(stderr.encode('utf-8')).hexdigest(),
        'account_fingerprint': evidence.account_fingerprint,
        'region': evidence.region,
        'provenance': evidence.provenance,
        'limitations': evidence.limitations,
        'redacted': changed or evidence.redacted,
    }
    temporary = meta_path.with_name(meta_path.name + '.tmp')
    temporary.write_text(json.dumps(meta, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, meta_path)
    return [str(stdout_path.relative_to(directory)).replace('\\', '/'),
            str(stderr_path.relative_to(directory)).replace('\\', '/'),
            str(meta_path.relative_to(directory)).replace('\\', '/')]
