"""Code-owned adapters for the Phase 1 offline learner fixture."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import iam_eval
import learn_schema
import vpc_path
import endpoint_path


class AdapterError(Exception):
    pass


def _fixture(scenario: dict[str, Any]) -> dict[str, Any]:
    fixture = scenario.get('fixture', {}).get('iam')
    if not isinstance(fixture, dict):
        raise AdapterError('scenario fixture is missing its iam mapping')
    return fixture


def _iam_investigation_fixture(scenario: dict[str, Any]) -> dict[str, Any]:
    fixture = scenario.get('fixture', {}).get('iam')
    if not isinstance(fixture, dict):
        raise AdapterError('investigation fixture is missing its iam mapping')
    try:
        iam_eval.validate_scenario(fixture)
    except (iam_eval.ScenarioError, KeyError, TypeError) as exc:
        raise AdapterError(f'investigation IAM fixture is invalid: {exc}') from exc
    return fixture


def _vpc_investigation_fixture(scenario: dict[str, Any]) -> dict[str, Any]:
    scenario_fixture = scenario.get('fixture', {})
    fixture = scenario_fixture.get('vpc')
    if fixture is None:
        if scenario_fixture.get('vpc_source') != 'vpc-traffic-path':
            raise AdapterError('investigation fixture has no registered VPC source')
        source_path = (Path(__file__).resolve().parents[2] / 'tests' / 'fixtures' / 'interactive'
                       / 'vpc-traffic-path.yaml')
        try:
            source = learn_schema.load_scenario(source_path)
        except (learn_schema.ScenarioError, OSError) as exc:
            raise AdapterError(f'cannot load the registered VPC source: {exc}') from exc
        fixture = source.get('fixture', {}).get('vpc')
    if not isinstance(fixture, dict):
        raise AdapterError('investigation fixture is missing its VPC mapping')
    try:
        vpc_path.validate_scenario(fixture)
    except (vpc_path.ScenarioError, KeyError, TypeError) as exc:
        raise AdapterError(f'investigation VPC fixture is invalid: {exc}') from exc
    return fixture


def _policy_json(fixture: dict[str, Any], names: list[str]) -> list[str]:
    return [f'{name}:\n{json.dumps(fixture["policies"][name], indent=2, sort_keys=True)}'
            for name in names]


def run_adapter(operation: str, scenario: dict[str, Any], *, evidence_choice: str | None = None,
                perturbation_choice: str | None = None) -> tuple[str, str, str, dict[str, Any]]:
    if operation == 'iam_policy_evidence':
        fixture = _iam_investigation_fixture(scenario)
        exp = fixture['experiments'][0]
        principal = fixture['principals'][exp['principal']]
        choice = evidence_choice
        if choice == 'identity':
            lines = ['Evidence class: FIXTURE policy input; no AWS request was observed.',
                     f'Request: {exp["action"]} {exp["resource"]}',
                     *_policy_json(fixture, principal.get('identity', []))]
            provenance = 'fixture'
        elif choice == 'boundary-session':
            names = [name for name in (principal.get('boundary'), principal.get('session_policy')) if name]
            lines = ['Evidence class: FIXTURE policy input; no AWS request was observed.', *_policy_json(fixture, names)]
            provenance = 'fixture'
        elif choice == 'resource-principal':
            name = exp.get('resource_policy')
            names = [name] if name else []
            lines = ['Evidence class: FIXTURE policy input; no AWS request was observed.',
                     f'Principal type: {principal["type"]}', f'Caller session ARN: {principal["arn"]}',
                     f'Role ARN: {principal.get("role_arn", "(none)")}', *_policy_json(fixture, names)]
            provenance = 'fixture'
        elif choice == 'model':
            result = iam_eval.evaluate(fixture, exp)
            lines = ['Evidence class: DERIVED constrained IAM model; not an AWS observation.',
                     f'Modeled decision: {result["decision"]}']
            provenance = 'derived'
        else:
            raise AdapterError('IAM policy evidence requires a registered evidence choice')
        return '\n'.join(lines) + '\n', '', provenance, {
            'operation': operation, 'evidence_choice': choice, 'fixture': scenario['fixture']['name']}
    if operation == 'iam_key_perturbation':
        fixture = _iam_investigation_fixture(scenario)
        baseline_fixture = copy.deepcopy(fixture)
        changed_fixture = copy.deepcopy(fixture)
        changed_exp = changed_fixture['experiments'][0]
        changed_exp['resource'] = 'arn:aws:s3:::release-bundles/public/release.zip'
        baseline = iam_eval.evaluate(baseline_fixture, baseline_fixture['experiments'][0])
        changed = iam_eval.evaluate(changed_fixture, changed_exp)
        stdout = '\n'.join([
            'Controlled fixture change: only the requested object key moved outside the restricted prefix.',
            f'Baseline modeled decision: {baseline["decision"]}',
            f'Changed modeled decision: {changed["decision"]}',
            'Evidence class: DERIVED constrained IAM model; not an AWS observation.',
        ]) + '\n'
        return stdout, '', 'derived', {'operation': operation, 'baseline': baseline['decision'],
                                        'perturbed': changed['decision'], 'fixture': scenario['fixture']['name']}
    if operation == 'vpc_path_evidence':
        fixture = _vpc_investigation_fixture(scenario)
        net = fixture['network']
        context = scenario['fixture'].get('path_context', {})
        choice = evidence_choice
        if choice == 'routing':
            lines = ['Evidence class: FIXTURE route-table and association input; route configuration does not prove delivery.']
            shown_tables = set()
            for subnet_name, subnet in net['subnets'].items():
                table_name = subnet['route_table']
                lines.append(f'{subnet_name} associated_table={table_name}')
                if table_name not in shown_tables:
                    shown_tables.add(table_name)
                    lines.extend(f'  {route["dest"]} -> {route["target"]} '
                                 f'(source={route.get("source", "static")})'
                                 for route in net['route_tables'][table_name])
            lines.extend(f'{key}: {value}' for key, value in context.items()
                         if key == 's3_gateway_endpoint')
            provenance = 'fixture'
        elif choice == 'return-path':
            lines = ['Evidence class: DERIVED single-VPC flow model; not an AWS packet observation.']
            for exp in fixture['experiments']:
                result = vpc_path.evaluate(net, exp['flow'])
                lines.append(f'[{exp["id"]}] modeled path: {result["outcome"]}')
                for leg in ('forward', 'return'):
                    lines.append(f'  {leg}:')
                    if not result[leg]:
                        lines.append('    not evaluated')
                    else:
                        lines.extend(f'    {step["decision"]:<5} {step["check"]}: {step["detail"]}'
                                     for step in result[leg])
            provenance = 'derived'
        elif choice in ('service-path', 'authorization', 'cost'):
            keys = {'service-path': ('external_destination', 'private_service_endpoint',
                                     's3_gateway_endpoint', 'dns'),
                    'authorization': ('authorization',),
                    'cost': ('cost_context',)}[choice]
            label = {'service-path': 'FIXTURE egress configuration; no DNS resolution or service access was observed.',
                     'authorization': 'FIXTURE scope statement; no service authorization result is supplied.',
                     'cost': 'QUALITATIVE documented-behavior context; no account pricing or usage is verified.'}[choice]
            lines = [f'Evidence class: {label}']
            lines.extend(f'{key}: {context[key]}' for key in keys if key in context)
            provenance = 'fixture'
        else:
            raise AdapterError('VPC path evidence requires a registered evidence choice')
        return '\n'.join(lines) + '\n', '', provenance, {
            'operation': operation, 'evidence_choice': choice,
            'fixture': scenario['fixture']['name']}
    if operation == 'vpc_return_rule_perturbation':
        fixture = _vpc_investigation_fixture(scenario)
        net = fixture['network']
        baseline = {exp['id']: vpc_path.evaluate(net, exp['flow'])['outcome']
                    for exp in fixture['experiments']}
        changed_net = copy.deepcopy(net)
        changed_net['nacls']['acl-private']['outbound'].append({
            'rule': 105, 'protocol': 'tcp', 'from': 49152, 'to': 49152,
            'cidr': '0.0.0.0/0', 'action': 'allow'})
        changed = {exp['id']: vpc_path.evaluate(changed_net, exp['flow'])['outcome']
                   for exp in fixture['experiments']}
        stdout = '\n'.join([
            'Controlled fixture change: added only an outbound NACL allow for the reply port in acl-private.',
            'Baseline modeled paths: ' + ', '.join(f'{name}={value}' for name, value in baseline.items()),
            'Changed modeled paths: ' + ', '.join(f'{name}={value}' for name, value in changed.items()),
            'This path model does not evaluate service authorization or prove AWS reachability.',
            'Evidence class: DERIVED single-VPC flow model; not an AWS observation.',
        ]) + '\n'
        return stdout, '', 'derived', {'operation': operation, 'baseline': baseline,
                                        'perturbed': changed, 'fixture': fixture['name']}
    if operation in ('vpc_route_evidence', 'vpc_return_evidence', 'vpc_service_evidence'):
        net = scenario.get('fixture', {}).get('vpc')
        if not isinstance(net, dict):
            raise AdapterError('scenario fixture is missing its vpc mapping')
        vpc_path.validate_scenario(net)
        results = vpc_path.run_scenario(net)
        if operation == 'vpc_route_evidence':
            lines = ['Evidence path: ROUTING', 'Longest-prefix and route-target observations:']
            for table_name, routes in net['network']['route_tables'].items():
                lines.append(f'  {table_name}:')
                lines += [f'    {route["dest"]} -> {route["target"]} (source={route.get("source", "static")})'
                          for route in routes]
            lines.append('Evidence class: FIXTURE route configuration; no live packet delivery is proven.')
            stdout = '\n'.join(lines) + '\n'
        elif operation == 'vpc_return_evidence':
            lines = ['Evidence path: RETURN-PATH CONTROLS', 'NACL and SG/connection-tracking observations:']
            for result in results:
                lines.append(f'  [{result["id"]}] {result["outcome"]}')
                for step in result['forward'] + result['return']:
                    lines.append(f'    {step["decision"]:<5} {step["check"]}: {step["detail"]}')
            lines.append('Evidence class: DERIVED VPC model; SG statefulness and NACL statelessness are modeled only.')
            stdout = '\n'.join(lines) + '\n'
        else:
            private_routes = net['network']['route_tables']['rtb-private']
            nat_routes = net['network']['nat_gateways']
            lines = ['Evidence path: SERVICE CONNECTIVITY',
                     '  S3 prefix-list/gateway endpoint route: absent in the curated private tables.',
                     '  Interface endpoint/DNS configuration: absent in this curated fixture.',
                     '  NAT/IGW fallback: ' + ('present' if nat_routes else 'absent') + '.',
                     '  Route targets: ' + ', '.join(f'{r["dest"]}->{r["target"]}' for r in private_routes),
                     '  This distinguishes private endpoint vs general egress vs no customer-VPC path, but not live DNS or bucket policy.',
                     'Evidence class: FIXTURE and documented-behavior model; not an AWS observation.']
            stdout = '\n'.join(lines) + '\n'
        return stdout, '', 'derived', {'operation': operation, 'evidence_choice': evidence_choice,
                                       'fixture': net.get('name', 'curated-vpc-path')}
    if operation in ('vpc_evaluate', 'vpc_perturbation'):
        net = scenario.get('fixture', {}).get('vpc')
        if not isinstance(net, dict):
            raise AdapterError('scenario fixture is missing its vpc mapping')
        vpc_path.validate_scenario(net)
        baseline = vpc_path.run_scenario(net)
        if operation == 'vpc_perturbation':
            perturbed = copy.deepcopy(net)
            if perturbation_choice == 'remove-nacl-return':
                acl = perturbed['network']['nacls']['acl-private']['outbound']
                acl.append({'rule': 105, 'protocol': 'tcp', 'from': 49152, 'to': 49152,
                            'cidr': '0.0.0.0/0', 'action': 'allow'})
                change = 'removed the outbound reply-port NACL gap while preserving routes and SG rules'
            elif perturbation_choice == 'remove-route':
                if perturbed['network'].get('route_tables', {}).get('rtb-private'):
                    for route in perturbed['network']['route_tables']['rtb-private']:
                        if route['dest'] == '0.0.0.0/0':
                            route['target'] = 'blackhole'
                            break
                change = 'changed the private default route to a blackhole while preserving NACL and SG rules'
            else:
                raise AdapterError('vpc_perturbation requires remove-nacl-return or remove-route')
            vpc_path.validate_scenario(perturbed)
            perturbed_results = vpc_path.run_scenario(perturbed)
            stdout = f'Controlled perturbation: {change}.\n'
            stdout += 'Baseline: ' + ', '.join(f'{r["id"]}={r["outcome"]}' for r in baseline) + '\n'
            stdout += 'Perturbed: ' + ', '.join(f'{r["id"]}={r["outcome"]}' for r in perturbed_results) + '\n'
            stdout += vpc_path.format_report(perturbed, perturbed_results)
        else:
            stdout = vpc_path.format_report(net, baseline)
        return stdout, '', 'derived', {'operation': operation, 'fixture': net.get('name', 'curated-vpc-path')}
    if operation == 'cost_evidence':
        endpoint = scenario.get('fixture', {}).get('endpoint')
        if not isinstance(endpoint, dict):
            raise AdapterError('scenario fixture is missing its endpoint mapping')
        lines = ['Evidence path: COST AND ISOLATION TRADE-OFF',
                 '  Gateway endpoint: no endpoint-hour charge in the documented model; route and policy controls still apply.',
                 '  Interface endpoint: hourly and per-GB charges; private DNS and endpoint SG/DNS configuration apply.',
                 '  NAT: hourly and per-GB charges; it provides general internet egress, not private-only service isolation.',
                 '  No endpoint or NAT: no route means no service connectivity and no additional endpoint charge.',
                 'Evidence class: QUALITATIVE documented-behavior cost note; account pricing is not verified.']
        return '\n'.join(lines) + '\n', '', 'derived', {'operation': operation,
                                                        'evidence_choice': evidence_choice,
                                                        'fixture': endpoint.get('name', 'curated-private-access')}
    if operation in ('endpoint_evaluate', 'endpoint_perturbation', 'endpoint_policy_perturbation', 'route_perturbation'):
        endpoint = scenario.get('fixture', {}).get('endpoint')
        if not isinstance(endpoint, dict):
            raise AdapterError('scenario fixture is missing its endpoint mapping')
        endpoint_path.validate(endpoint)
        baseline = endpoint_path.run_scenario(endpoint)
        if operation in ('endpoint_perturbation', 'endpoint_policy_perturbation', 'route_perturbation'):
            perturbed = copy.deepcopy(endpoint)
            if operation in ('endpoint_perturbation', 'endpoint_policy_perturbation') or perturbation_choice == 'require-source-vpce':
                for bucket in perturbed.get('buckets', {}).values():
                    bucket['require_vpce'] = 'vpce-gw-s3'
                change = 'required the gateway endpoint in bucket policy conditions while preserving routes and IAM'
            elif perturbation_choice == 'remove-gateway-route':
                for routes in perturbed['route_tables'].values():
                    perturbed_routes = [route for route in routes if not (route['dest'] == 'pl:s3')]
                    routes[:] = perturbed_routes
                change = 'removed the S3 prefix-list route while preserving IAM and bucket-policy conditions'
            else:
                raise AdapterError('cross-week perturbation requires require-source-vpce or remove-gateway-route')
            endpoint_path.validate(perturbed)
            perturbed_results = endpoint_path.run_scenario(perturbed)
            stdout = f'Controlled perturbation: {change}.\n'
            stdout += 'Baseline: ' + ', '.join(f'{r["id"]}={r["outcome"]}' for r in baseline) + '\n'
            stdout += 'Perturbed: ' + ', '.join(f'{r["id"]}={r["outcome"]}' for r in perturbed_results) + '\n'
            stdout += endpoint_path.format_report(perturbed, perturbed_results)
        else:
            stdout = endpoint_path.format_report(endpoint, baseline)
        return stdout, '', 'derived', {'operation': operation, 'fixture': endpoint.get('name', 'curated-private-access')}
    fixture = _fixture(scenario)
    iam_eval.validate_scenario(fixture)
    if operation == 'iam_evaluate':
        results = iam_eval.run_scenario(fixture)
        stdout = iam_eval.format_report(fixture, results)
        return stdout, '', 'derived', {'operation': operation, 'fixture': fixture.get('name', 'curated-iam-boundary')}
    if operation in ('identity_match', 'boundary_match'):
        exp = fixture['experiments'][0]
        who = fixture['principals'][exp['principal']]
        names = who.get('identity', []) if operation == 'identity_match' else ([who['boundary']] if who.get('boundary') else [])
        lines = [f'Fixture: {scenario["fixture"]["name"]}',
                 f'Request: {exp["action"]} {exp["resource"]}',
                 f'Policy names: {", ".join(names) if names else "(none)"}']
        for name in names:
            policy = fixture['policies'][name]
            lines.append(json.dumps(policy, indent=2, sort_keys=True))
        lines.append('Evidence class: FIXTURE; this is not an AWS observation or a complete authorization decision.')
        return '\n'.join(lines) + '\n', '', 'fixture', {'operation': operation}
    if operation in ('iam_perturbation', 'iam_perturbation_resource'):
        perturbed = copy.deepcopy(fixture)
        exp = fixture['experiments'][0]
        perturbed_exp = perturbed['experiments'][0]
        if operation == 'iam_perturbation':
            perturbed['principals'][exp['principal']].pop('boundary', None)
            change = 'remove the permissions boundary'
        else:
            perturbed_exp['resource'] = 'arn:aws:s3:::team-artifacts/public/report.txt'
            change = 'request an object outside the denied prefix'
        result = iam_eval.evaluate(perturbed, perturbed_exp)
        baseline = iam_eval.evaluate(fixture, exp)
        stdout = '\n'.join([
            f'Controlled perturbation: {change}.',
            f'Baseline decision: {baseline["decision"]} ({baseline["decided_by"]})',
            f'Perturbed decision: {result["decision"]} ({result["decided_by"]})',
            'What remains unknown: live identity policies, account boundaries, conditions, bucket policy and SCP visibility.',
            'Evidence class: DERIVED from the curated offline fixture; not observed in AWS.',
        ]) + '\n'
        return stdout, '', 'derived', {'operation': operation, 'baseline': baseline['decision'], 'perturbed': result['decision']}
    raise AdapterError(f'unregistered adapter operation {operation!r}')
