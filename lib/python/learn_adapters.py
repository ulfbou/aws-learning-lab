"""Code-owned adapters for the Phase 1 offline learner fixture."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import iam_eval


class AdapterError(Exception):
    pass


def _fixture(scenario: dict[str, Any]) -> dict[str, Any]:
    fixture = scenario.get('fixture', {}).get('iam')
    if not isinstance(fixture, dict):
        raise AdapterError('scenario fixture is missing its iam mapping')
    return fixture


def run_adapter(operation: str, scenario: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]]:
    fixture = _fixture(scenario)
    iam_eval.validate_scenario(fixture)
    if operation == 'iam_evaluate':
        results = iam_eval.run_scenario(fixture)
        stdout = iam_eval.format_report(fixture, results)
        return stdout, '', 'aws_simulated', {'operation': operation, 'fixture': fixture.get('name', 'curated-iam-boundary')}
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
        result = iam_eval.evaluate(fixture, exp)
        lines.append(f'Model decision: {result["decision"]} ({result["decided_by"]})')
        lines.append('Evidence class: FIXTURE/derived; this is not an AWS observation.')
        return '\n'.join(lines) + '\n', '', 'fixture', {'operation': operation}
    if operation == 'iam_perturbation':
        perturbed = copy.deepcopy(fixture)
        principal = perturbed['principals']['deploy-role']
        principal.pop('boundary', None)
        exp = perturbed['experiments'][0]
        perturbed_exp = copy.deepcopy(exp)
        perturbed_exp['expect'] = iam_eval.evaluate(perturbed, perturbed_exp)['decision']
        # Replace the expectation so the deterministic perturbation report is based on the actual model result.
        perturbed['experiments'][0] = perturbed_exp
        result = iam_eval.evaluate(perturbed, perturbed_exp)
        baseline = iam_eval.evaluate(fixture, exp)
        stdout = '\n'.join([
            'Controlled perturbation: remove the permissions boundary.',
            f'Baseline decision: {baseline["decision"]} ({baseline["decided_by"]})',
            f'Perturbed decision: {result["decision"]} ({result["decided_by"]})',
            'What remains unknown: live identity policies, account boundaries, conditions, bucket policy and SCP visibility.',
            'Evidence class: DERIVED from the curated offline fixture; not observed in AWS.',
        ]) + '\n'
        return stdout, '', 'derived', {'operation': operation, 'baseline': baseline['decision'], 'perturbed': result['decision']}
    raise AdapterError(f'unregistered adapter operation {operation!r}')
