"""Offline model of IAM policy evaluation for one request inside one account.

It follows the order in the AWS documentation page "How AWS enforcement code logic
evaluates requests to allow or deny access" (checked 25 December 2026): explicit
deny first, then RCPs, SCPs, resource-based policies, identity-based policies,
permissions boundaries and session policies. Results are SIMULATED. They show what
the model predicts, not what AWS did. The module never contacts AWS or reads
credentials. The ``export`` command only writes local files.

Decisions use the simulator's vocabulary: allowed, implicitDeny, explicitDeny.

Modeled: Action and Resource matching with ``*`` and ``?``, Effect, and Principal
given as exact ARNs. Anything else in a statement (Condition, NotAction, NotResource,
NotPrincipal, ``*`` or account-root principals) is REJECTED, never ignored, because
silently skipping it would produce a wrong decision. Not modeled: cross-account
requests, conditions, service-linked roles and the management account (exempt from
SCPs), resource policies that are required (IAM trust policies, KMS key policies),
S3 ACLs and Block Public Access, VPC endpoint policies.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DECISIONS = ('allowed', 'implicitDeny', 'explicitDeny')
SESSION_TYPES = ('role-session', 'federated-user')
PRINCIPAL_TYPES = ('user',) + SESSION_TYPES
STATEMENT_KEYS = {'Sid', 'Effect', 'Action', 'Resource', 'Principal'}
REGION = 'eu-north-1'


class ScenarioError(Exception):
    """The scenario is unusable or uses something the model does not implement."""


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else [value]


def _wildcard(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile('^' + re.escape(pattern).replace(r'\*', '.*').replace(r'\?', '.') + '$', flags)


def _matches(patterns: list[str], value: str, ignore_case: bool) -> bool:
    flags = re.IGNORECASE if ignore_case else 0
    return any(_wildcard(p, flags).match(value) for p in patterns)


# ------------------------------------------------------------------ policies

def check_policy(name: str, policy: dict, *, resource_policy: bool = False) -> None:
    """Reject anything the model would otherwise silently ignore."""
    if not isinstance(policy, dict) or 'Statement' not in policy:
        raise ScenarioError(f'policy {name!r} has no Statement')
    for index, stmt in enumerate(_as_list(policy['Statement'])):
        where = f'policy {name!r} statement #{index + 1}'
        unsupported = set(stmt) - STATEMENT_KEYS
        if unsupported:
            raise ScenarioError(f'{where}: unsupported element(s) {sorted(unsupported)} (not modeled)')
        if stmt.get('Effect') not in ('Allow', 'Deny'):
            raise ScenarioError(f'{where}: Effect must be Allow or Deny')
        for key in ('Action', 'Resource'):
            if key not in stmt:
                raise ScenarioError(f'{where}: missing {key}')
        if resource_policy and 'Principal' not in stmt:
            raise ScenarioError(f'{where}: a resource policy statement needs a Principal')
        if not resource_policy and 'Principal' in stmt:
            raise ScenarioError(f'{where}: Principal is not valid in an identity, boundary, session, SCP or RCP policy')
        if 'Principal' in stmt:
            for arn in _principal_arns(stmt['Principal'], where):
                if arn == '*' or arn.endswith(':root'):
                    raise ScenarioError(f'{where}: principal {arn!r} is not modeled (use an exact user, role or session ARN)')


def _principal_arns(principal: Any, where: str) -> list[str]:
    if not isinstance(principal, dict) or set(principal) != {'AWS'}:
        raise ScenarioError(f'{where}: Principal must be {{"AWS": <arn or list of arns>}} (others are not modeled)')
    return [str(a) for a in _as_list(principal['AWS'])]


def _statements(policy: dict) -> list[dict]:
    return _as_list(policy['Statement'])


def _applies(stmt: dict, action: str, resource: str) -> bool:
    return (_matches([str(a) for a in _as_list(stmt['Action'])], action, True)
            and _matches([str(r) for r in _as_list(stmt['Resource'])], resource, False))


def _find(policies: dict[str, dict], names: list[str], effect: str, action: str, resource: str,
          principal_arns: set[str] | None = None) -> str | None:
    """First statement with ``effect`` that applies, as 'policy#n', else None."""
    for name in names:
        for index, stmt in enumerate(_statements(policies[name])):
            if stmt['Effect'] != effect or not _applies(stmt, action, resource):
                continue
            if principal_arns is not None and not (principal_arns & set(_principal_arns(stmt['Principal'], name))):
                continue
            return f'{name}#{index + 1}'
    return None


# ----------------------------------------------------------------- evaluator

def evaluate(scenario: dict, exp: dict) -> dict[str, Any]:
    policies = scenario['policies']
    who = scenario['principals'][exp['principal']]
    action, resource = exp['action'], exp['resource']
    rp_name = exp.get('resource_policy')
    steps: list[dict[str, str]] = []

    def step(stage: str, decision: str, detail: str) -> None:
        steps.append({'stage': stage, 'decision': decision, 'detail': detail})

    def finish(decision: str, stage: str) -> dict[str, Any]:
        return {'decision': decision, 'decided_by': stage, 'steps': steps}

    identity = who.get('identity', [])
    boundary = [who['boundary']] if who.get('boundary') else []
    session = [who['session_policy']] if who.get('session_policy') and who['type'] in SESSION_TYPES else []
    scp_levels, rcp_levels = scenario.get('scp_levels', []), scenario.get('rcp_levels', [])
    rp = [rp_name] if rp_name else []
    arns = {who['arn']} | ({who['role_arn']} if who.get('role_arn') else set()) | \
           ({who['federated_by']} if who.get('federated_by') else set())

    # 1. Explicit deny anywhere ends evaluation.
    sources = [('identity policy', identity), ('permissions boundary', boundary), ('session policy', session)]
    sources += [(f'SCP level {i + 1}', lvl) for i, lvl in enumerate(scp_levels)]
    sources += [(f'RCP level {i + 1}', lvl) for i, lvl in enumerate(rcp_levels)]
    for label, names in sources:
        hit = _find(policies, names, 'Deny', action, resource)
        if hit:
            step('explicit deny', 'deny', f'{label}: {hit} denies {action} on {resource}')
            return finish('explicitDeny', f'{label} Deny')
    hit = _find(policies, rp, 'Deny', action, resource, arns)
    if hit:
        step('explicit deny', 'deny', f'resource policy: {hit} denies the principal')
        return finish('explicitDeny', 'resource policy Deny')
    step('explicit deny', 'pass', f'no applicable Deny in {sum(len(n) for _, n in sources) + len(rp)} policy attachment(s)')

    # 2 and 3. Organizations guardrails: every level needs an Allow; they never grant by themselves.
    for kind, levels in (('RCP', rcp_levels), ('SCP', scp_levels)):
        for i, names in enumerate(levels):
            hit = _find(policies, names, 'Allow', action, resource)
            if not hit:
                step(kind, 'deny', f'level {i + 1} has no Allow for {action}: implicit deny')
                return finish('implicitDeny', f'{kind} level {i + 1}')
            step(kind, 'pass', f'level {i + 1} allows via {hit}')
        if not levels:
            step(kind, 'skip', f'no {kind} in this scenario')

    # 4. Resource policy: an Allow that names the caller directly can grant on its own.
    skip_identity = False
    allow = _find(policies, rp, 'Allow', action, resource, arns)
    if allow:
        stmt_arns = {a for n in rp for s in _statements(policies[n]) for a in _principal_arns(s['Principal'], n)
                     if s['Effect'] == 'Allow' and _applies(s, action, resource)}
        direct = who['arn'] in stmt_arns
        if direct:
            step('resource policy', 'allow', f'{allow} names the caller ({who["type"]}) directly: '
                 'identity policy, permissions boundary and session policy cannot limit it (documented)')
            return finish('allowed', 'resource policy Allow (direct)')
        skip_identity = True
        step('resource policy', 'pass', f'{allow} names {"the role" if who["type"] == "role-session" else "the IAM user that federated"}, '
             'not the session: no identity Allow is needed, but boundary and session policy still apply (documented)')
    elif rp:
        step('resource policy', 'skip', 'no Allow in the resource policy names this caller; identity policies decide')
    else:
        step('resource policy', 'skip', 'no resource policy')

    # 5. Identity-based policies.
    if skip_identity:
        step('identity policy', 'skip', 'not required: the resource policy already granted')
    elif _find(policies, identity, 'Allow', action, resource):
        step('identity policy', 'pass', f'{_find(policies, identity, "Allow", action, resource)} allows')
    else:
        step('identity policy', 'deny', 'no Allow in any identity policy: implicit deny')
        return finish('implicitDeny', 'identity policy')

    # 6. Permissions boundary.
    if boundary:
        hit = _find(policies, boundary, 'Allow', action, resource)
        if not hit:
            step('permissions boundary', 'deny', 'boundary has no Allow for this action: implicit deny')
            return finish('implicitDeny', 'permissions boundary')
        step('permissions boundary', 'pass', f'{hit} allows')
    else:
        step('permissions boundary', 'skip', 'no boundary')

    # 7. Session policy.
    if session:
        hit = _find(policies, session, 'Allow', action, resource)
        if not hit:
            step('session policy', 'deny', 'session policy has no Allow for this action: implicit deny')
            return finish('implicitDeny', 'session policy')
        step('session policy', 'pass', f'{hit} allows')
    else:
        step('session policy', 'skip', 'no session policy applies')
    step('result', 'allow', 'every applicable layer allowed and nothing denied')
    return finish('allowed', 'all layers')


# ------------------------------------------------------------------ scenarios

def validate_scenario(scenario: dict) -> None:
    for key in ('policies', 'principals', 'experiments'):
        if key not in scenario:
            raise ScenarioError(f'scenario lacks {key!r}')
    policies = scenario['policies']
    rp_names = {e['resource_policy'] for e in scenario['experiments'] if e.get('resource_policy')}
    for name, policy in policies.items():
        check_policy(name, policy, resource_policy=name in rp_names)

    def known(names: list[str], where: str) -> None:
        for n in names:
            if n not in policies:
                raise ScenarioError(f'{where} references unknown policy {n!r}')

    for pname, who in scenario['principals'].items():
        if who.get('type') not in PRINCIPAL_TYPES:
            raise ScenarioError(f'principal {pname!r}: type must be one of {PRINCIPAL_TYPES}')
        if 'arn' not in who:
            raise ScenarioError(f'principal {pname!r}: missing arn')
        if who['type'] == 'role-session' and 'role_arn' not in who:
            raise ScenarioError(f'principal {pname!r}: a role session needs role_arn')
        if who['type'] == 'federated-user' and 'federated_by' not in who:
            raise ScenarioError(f'principal {pname!r}: a federated user needs federated_by')
        known(who.get('identity', []) + [x for x in (who.get('boundary'), who.get('session_policy')) if x], f'principal {pname!r}')
    for key in ('scp_levels', 'rcp_levels'):
        for level in scenario.get(key, []):
            known(level, key)
    for exp in scenario['experiments']:
        if exp.get('expect') not in DECISIONS:
            raise ScenarioError(f'experiment {exp.get("id")!r}: expect must be one of {DECISIONS}')
        if exp.get('principal') not in scenario['principals']:
            raise ScenarioError(f'experiment {exp.get("id")!r}: unknown principal {exp.get("principal")!r}')
        if exp.get('resource_policy'):
            known([exp['resource_policy']], f'experiment {exp.get("id")!r}')


def run_scenario(scenario: dict) -> list[dict[str, Any]]:
    validate_scenario(scenario)
    results = []
    for exp in scenario['experiments']:
        out = evaluate(scenario, exp)
        results.append({'id': exp['id'], 'question': exp['question'], 'principal': exp['principal'],
                        'action': exp['action'], 'resource': exp['resource'], 'expect': exp['expect'],
                        'why': exp.get('why', ''), 'matches_expectation': out['decision'] == exp['expect'], **out})
    return results


def format_report(scenario: dict, results: list[dict[str, Any]]) -> str:
    lines = [f'Scenario: {scenario.get("name", "?")}',
             'Evidence class: SIMULATED (offline model of documented behavior; not observed in AWS)', '']
    for r in results:
        who = scenario['principals'][r['principal']]
        lines += [f'[{r["id"]}] {r["question"]}',
                  f'  request: {r["principal"]} ({who["type"]}) {r["action"]} {r["resource"]}',
                  f'  expected: {r["expect"]}   simulated: {r["decision"]}   '
                  f'{"MATCH" if r["matches_expectation"] else "MISMATCH"}   decided by: {r["decided_by"]}']
        lines += [f'    {s["decision"]:<5} {s["stage"]}: {s["detail"]}' for s in r['steps']]
        if r['why']:
            lines.append(f'  why: {r["why"]}')
        lines.append('')
    mismatches = sum(not r['matches_expectation'] for r in results)
    lines.append(f'Experiments: {len(results)}  mismatches with stated expectation: {mismatches}')
    return '\n'.join(lines)


# ------------------------------------------------------- export for the simulator

def export_simulator_inputs(scenario: dict, exp_id: str, out_dir: Path) -> list[str]:
    """Write local input files for ``aws iam simulate-custom-policy`` and return the command lines.

    The simulator is a separate engine. This only prepares inputs; it never runs aws.
    Session policies, SCPs and RCPs have no input here and are listed as omitted.
    """
    validate_scenario(scenario)
    exp = next((e for e in scenario['experiments'] if e['id'] == exp_id), None)
    if exp is None:
        raise ScenarioError(f'unknown experiment {exp_id!r}')
    policies, who = scenario['policies'], scenario['principals'][exp['principal']]
    out_dir.mkdir(parents=True, exist_ok=True)
    notes = []

    def write_list(filename: str, names: list[str]) -> str:
        (out_dir / filename).write_text(json.dumps([json.dumps(policies[n]) for n in names], indent=2), encoding='utf-8')
        return filename

    args = ['--action-names', exp['action'], '--resource-arns', exp['resource'], '--caller-arn', who['arn']]
    if who.get('identity'):
        args += ['--policy-input-list', f'file://{write_list("identity.list.json", who["identity"])}']
    else:
        notes.append('no identity policy: the CLI requires --policy-input-list, so an empty-statement placeholder is used')
        placeholder = {'Version': '2012-10-17', 'Statement': []}
        (out_dir / 'identity.list.json').write_text(json.dumps([json.dumps(placeholder)]), encoding='utf-8')
        args += ['--policy-input-list', 'file://identity.list.json']
    if who.get('boundary'):
        args += ['--permissions-boundary-policy-input-list', f'file://{write_list("boundary.list.json", [who["boundary"]])}']
    if exp.get('resource_policy'):
        (out_dir / 'resource-policy.json').write_text(json.dumps(policies[exp['resource_policy']], indent=2), encoding='utf-8')
        args += ['--resource-policy', 'file://resource-policy.json']
    omitted = [label for label, present in (('session policy', who.get('session_policy') and who['type'] in SESSION_TYPES),
                                            ('SCPs', scenario.get('scp_levels')), ('RCPs', scenario.get('rcp_levels'))) if present]
    if omitted:
        notes.append('omitted, no input for them in this export: ' + ', '.join(omitted) + ' (the comparison is then not like for like)')
    command = ('aws iam simulate-custom-policy ' + ' '.join(args) +
               f' --profile "$AWS_LAB_PROFILE" --region {REGION} --output json > sim.stdout.json 2> sim.stderr.txt; echo $? > sim.exit.txt')
    (out_dir / 'command.txt').write_text(command + '\n', encoding='utf-8')
    return [f'Wrote inputs to {out_dir}', f'Model decision to compare: {evaluate(scenario, exp)["decision"]}', command] + \
           [f'NOTE: {n}' for n in notes]


# ----------------------------------------------------------------------- CLI

def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ScenarioError(f'cannot read {path}: {exc}') from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Offline IAM policy-evaluation model. Never contacts AWS.')
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run', help='evaluate every experiment in a scenario JSON file')
    run.add_argument('scenario', type=Path)
    run.add_argument('--json', action='store_true')
    export = sub.add_parser('export', help='write input files and the command for aws iam simulate-custom-policy (does not run it)')
    export.add_argument('scenario', type=Path)
    export.add_argument('experiment')
    export.add_argument('--out', type=Path, required=True, help='directory outside the repository')
    args = parser.parse_args(argv)
    try:
        scenario = _load(args.scenario)
        if args.command == 'export':
            print('\n'.join(export_simulator_inputs(scenario, args.experiment, args.out)))
            return 0
        results = run_scenario(scenario)
    except ScenarioError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2) if args.json else format_report(scenario, results))
    return 0 if all(r['matches_expectation'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
