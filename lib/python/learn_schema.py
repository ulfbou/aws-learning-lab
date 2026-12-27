"""Validation and navigation for the narrow offline interactive scenario format."""
from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml

REGISTERED_CAPABILITIES = frozenset({'iam_evaluate', 'vpc_evaluate', 'endpoint_evaluate'})
SCHEMA_KEYS = {'schema_version', 'id', 'title', 'week', 'objective', 'prerequisites', 'mode',
               'cost_policy', 'capabilities', 'variables', 'steps', 'completion', 'fixture'}
VARIABLE_TYPES = {'string', 'integer', 'boolean', 'choice'}
STEP_KEYS = {'kind', 'prompt', 'options', 'operation', 'selection_step', 'next', 'variable', 'choices'}
STEP_KINDS = {'choice', 'prediction', 'reflection', 'operation', 'evidence', 'transfer', 'end'}
MODE_KEYS = frozenset({'offline', 'aws-read', 'hybrid'})


class ScenarioError(Exception):
    pass


class UniqueKeyLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader: UniqueKeyLoader, node: yaml.MappingNode, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        try:
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, (str, int, float, bool, type(None))):
                raise ScenarioError(f'invalid YAML key {key!r}; keys must be scalar strings or numbers')
            if key in mapping:
                raise ScenarioError(f'duplicate YAML key {key!r}')
            mapping[key] = loader.construct_object(value_node, deep=deep)
        except ScenarioError:
            raise
        except (TypeError, ValueError, AttributeError, yaml.YAMLError) as exc:
            raise ScenarioError(f'malformed YAML mapping key: {exc}') from exc
    return mapping


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def load_scenario(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding='utf-8')
        data = yaml.load(text, Loader=UniqueKeyLoader)
    except ScenarioError:
        raise
    except (OSError, UnicodeDecodeError, yaml.YAMLError, TypeError, ValueError, AttributeError) as exc:
        raise ScenarioError(f'cannot load scenario {path}: malformed YAML ({exc})') from exc
    try:
        validate_scenario(data)
    except ScenarioError:
        raise
    except (TypeError, ValueError, AttributeError, KeyError) as exc:
        raise ScenarioError(f'malformed scenario structure: {exc}') from exc
    return data


def validate_scenario(data: Any) -> None:
    if not isinstance(data, dict):
        raise ScenarioError('scenario root must be a mapping')
    unknown_keys = [key for key in data if not isinstance(key, str) or key not in SCHEMA_KEYS]
    unknown = unknown_keys
    if unknown:
        raise ScenarioError(f'unknown scenario keys: {sorted(map(str, unknown))}')
    required = {'schema_version', 'id', 'title', 'week', 'objective', 'prerequisites', 'mode',
                'cost_policy', 'capabilities', 'variables', 'steps', 'completion'}
    missing = required - set(data)
    if missing:
        raise ScenarioError(f'missing required scenario keys: {sorted(missing)}')
    if data['schema_version'] != 1:
        raise ScenarioError('schema_version must be 1')
    if not isinstance(data['id'], str) or not data['id'].strip():
        raise ScenarioError('id must be a non-empty string')
    if not isinstance(data['title'], str) or not data['title'].strip():
        raise ScenarioError('title must be a non-empty string')
    if not isinstance(data['objective'], str) or not data['objective'].strip():
        raise ScenarioError('objective must be a non-empty string')
    if not isinstance(data['cost_policy'], str) or not data['cost_policy'].strip():
        raise ScenarioError('cost_policy must be a non-empty string')
    if data['mode'] not in MODE_KEYS:
        raise ScenarioError('mode must be offline, aws-read or hybrid')
    if data['mode'] != 'offline':
        raise ScenarioError('Phase 1 only permits mode: offline')
    if not isinstance(data['week'], int) or isinstance(data['week'], bool) or data['week'] not in (1, 2):
        raise ScenarioError('week must be 1 or 2')
    if not isinstance(data['prerequisites'], list) or not all(isinstance(v, str) and v.strip() for v in data['prerequisites']):
        raise ScenarioError('prerequisites must be a list of strings')
    if not isinstance(data['capabilities'], list):
        raise ScenarioError('capabilities must be a list')
    unknown_caps = set(data['capabilities']) - REGISTERED_CAPABILITIES
    if unknown_caps:
        raise ScenarioError(f'unregistered capabilities: {sorted(unknown_caps)}')
    if not isinstance(data['variables'], dict):
        raise ScenarioError('variables must be a mapping')
    for name, spec in data['variables'].items():
        if not isinstance(name, str) or not isinstance(spec, dict):
            raise ScenarioError('each variable must have a string name and typed specification')
        if set(spec) - {'type', 'enum', 'minimum', 'maximum'}:
            raise ScenarioError(f'variable {name!r} has unknown fields')
        if spec.get('type') not in VARIABLE_TYPES:
            raise ScenarioError(f'variable {name!r} has unsupported type')
        if set(spec) != ({'type', 'enum'} if spec.get('type') == 'choice' else {'type'} | ({'enum'} if 'enum' in spec else set()) | ({'minimum', 'maximum'} if spec.get('type') in ('integer', 'choice') else set())):
            raise ScenarioError(f'variable {name!r} has inconsistent typed fields')
        if 'enum' in spec and (not isinstance(spec['enum'], list) or not spec['enum'] or
                               not all(isinstance(v, str) for v in spec['enum'])):
            raise ScenarioError(f'variable {name!r} enum must be a non-empty list of strings')
        if spec.get('type') == 'integer' and 'minimum' in spec and 'maximum' in spec:
            if not isinstance(spec['minimum'], int) or isinstance(spec['minimum'], bool) or not isinstance(spec['maximum'], int) or isinstance(spec['maximum'], bool) or spec['minimum'] > spec['maximum']:
                raise ScenarioError(f'variable {name!r} has invalid integer bounds')
    steps = data['steps']
    if not isinstance(steps, dict) or not steps:
        raise ScenarioError('steps must be a non-empty mapping')
    for step_id, step in steps.items():
        if not isinstance(step_id, str) or not isinstance(step, dict):
            raise ScenarioError('each step must have a string ID and mapping value')
        unknown_step = set(step) - STEP_KEYS
        if unknown_step:
            raise ScenarioError(f'step {step_id!r} has unknown fields: {sorted(unknown_step)}')
        kind = step.get('kind')
        if kind not in STEP_KINDS:
            raise ScenarioError(f'step {step_id!r} has unsupported kind {kind!r}')
        if not isinstance(step.get('prompt'), str):
            raise ScenarioError(f'step {step_id!r} requires a prompt')
        if isinstance(step.get('operation'), str) and '$' in step['operation']:
            raise ScenarioError(f'step {step_id!r} has unsafe operation interpolation')
        if kind in ('choice', 'prediction', 'transfer'):
            _validate_options(step_id, step)
        else:
            if 'options' in step:
                raise ScenarioError(f'step {step_id!r} of kind {kind} cannot have options')
        if 'selection_step' in step and (kind not in ('operation', 'evidence')
                                         or not isinstance(step['selection_step'], str)):
            raise ScenarioError(f'step {step_id!r} selection_step is valid only on an operation or evidence step')
        if kind in ('operation', 'evidence'):
            operation = step.get('operation')
            if operation not in ('iam_evaluate', 'identity_match', 'boundary_match', 'iam_perturbation',
                                 'iam_perturbation_resource', 'vpc_evaluate', 'vpc_perturbation',
                                 'vpc_route_evidence', 'vpc_return_evidence', 'vpc_service_evidence',
                                 'endpoint_evaluate', 'endpoint_perturbation',
                                 'endpoint_policy_perturbation', 'route_perturbation', 'cost_evidence',
                                 'iam_policy_evidence', 'iam_key_perturbation',
                                 'vpc_path_evidence', 'vpc_return_rule_perturbation'):
                raise ScenarioError(f'step {step_id!r} has unregistered operation {operation!r}')
            if kind == 'evidence' and operation not in ('identity_match', 'boundary_match',
                                                        'vpc_evaluate', 'vpc_route_evidence',
                                                        'vpc_return_evidence', 'vpc_service_evidence',
                                                        'endpoint_evaluate', 'cost_evidence',
                                                        'iam_policy_evidence', 'vpc_path_evidence'):
                raise ScenarioError(f'evidence step {step_id!r} has unsupported evidence operation')
        if kind in ('choice', 'prediction', 'transfer'):
            if set(step) - STEP_KEYS or 'next' in step:
                raise ScenarioError(f'step {step_id!r} must use fixed options and must not have a direct next')
        elif kind == 'end':
            if set(step) - {'kind', 'prompt', 'next'}:
                raise ScenarioError(f'step {step_id!r} has unsupported end-step fields')
            if 'next' in step and not isinstance(step['next'], str):
                raise ScenarioError(f'step {step_id!r} end target must be a step ID')
        elif not isinstance(step.get('next'), str):
            raise ScenarioError(f'step {step_id!r} requires next')
        _reject_interpolation(step_id, step)
    if 'observe_brief' not in steps:
        raise ScenarioError("missing required start step 'observe_brief'")
    if 'end' not in steps:
        raise ScenarioError("missing required terminal step 'end'")
    if steps['end'].get('kind') != 'end':
        raise ScenarioError("step 'end' must use kind end")
    _validate_targets(steps)
    for step_id, step in steps.items():
        selection_step = step.get('selection_step')
        if selection_step is not None:
            if selection_step not in steps or steps[selection_step].get('kind') != 'choice':
                raise ScenarioError(f"step {step_id!r} selection_step must reference a choice step")
    _validate_graph(steps)
    completion = data.get('completion')
    if not isinstance(completion, dict):
        raise ScenarioError('completion must be a mapping')
    if set(completion) != {'report_title', 'summary'}:
        raise ScenarioError('completion requires only report_title and summary')
    if not isinstance(completion['report_title'], str) or not isinstance(completion['summary'], str):
        raise ScenarioError('completion report_title and summary must be strings')
    if 'fixture' in data:
        fixture = data['fixture']
        if not isinstance(fixture, dict) or not isinstance(fixture.get('name'), str) or not isinstance(fixture.get('limitations'), list) or not all(isinstance(v, str) for v in fixture['limitations']):
            raise ScenarioError('fixture requires name and a list of limitations')


def _validate_options(step_id: str, step: dict[str, Any]) -> None:
    options = step.get('options')
    if not isinstance(options, list) or len(options) < 2:
        raise ScenarioError(f'step {step_id!r} requires at least two fixed options')
    ids = set()
    for option in options:
        if not isinstance(option, dict) or set(option) - {'id', 'label', 'next'}:
            raise ScenarioError(f'step {step_id!r} has invalid option fields')
        if set(option) != {'id', 'label', 'next'}:
            raise ScenarioError(f'step {step_id!r} options require id, label and next')
        if not isinstance(option['id'], str) or not isinstance(option['label'], str) or not isinstance(option['next'], str):
            raise ScenarioError(f'step {step_id!r} option fields must be strings')
        if option['id'] in ids:
            raise ScenarioError(f'step {step_id!r} has duplicate option id {option['id']!r}')
        ids.add(option['id'])


def _reject_interpolation(step_id: str, value: Any, active: set[int] | None = None) -> None:
    active = set() if active is None else active
    if isinstance(value, str) and ('${' in value or '{{' in value or '$(' in value):
        raise ScenarioError(f'step {step_id!r} contains unsafe variable interpolation')
    if isinstance(value, (dict, list)):
        identity = id(value)
        if identity in active:
            raise ScenarioError(f'step {step_id!r} contains an unsupported recursive structure')
        active.add(identity)
        if isinstance(value, dict):
            for key, child in value.items():
                _reject_interpolation(step_id, key, active)
                _reject_interpolation(step_id, child, active)
        else:
            for child in value:
                _reject_interpolation(step_id, child, active)
        active.remove(identity)


def _validate_targets(steps: dict[str, Any]) -> None:
    ids = set(steps)
    for step_id, step in steps.items():
        targets = []
        if isinstance(step.get('next'), str):
            targets.append(step['next'])
        if 'options' in step:
            targets.extend(option['next'] for option in step['options'])
        for target in targets:
            if target not in ids:
                raise ScenarioError(f'step {step_id!r} has missing target {target!r}')


def _validate_graph(steps: dict[str, Any]) -> None:
    reachable = set()
    stack = ['observe_brief']
    while stack:
        step_id = stack.pop()
        if step_id in reachable:
            continue
        reachable.add(step_id)
        step = steps[step_id]
        if isinstance(step.get('next'), str):
            stack.append(step['next'])
        for option in step.get('options', []):
            stack.append(option['next'])
    kinds = {steps[step_id].get('kind') for step_id in reachable}
    required_kinds = {'prediction', 'reflection', 'transfer', 'end'}
    missing = required_kinds - kinds
    if missing:
        raise ScenarioError(f'unreachable required step kinds: {sorted(missing)}')
    if not any(steps[step_id].get('kind') in ('choice', 'operation', 'evidence')
               and step_id not in ('observe_brief', 'transfer')
               for step_id in reachable):
        raise ScenarioError('unreachable required perturbation or investigation step')

    path_counts = {}
    def visit(step_id: str, active: set[str]) -> None:
        if step_id in active:
            raise ScenarioError(f'unbounded cycle detected at step {step_id!r}')
        if step_id in path_counts:
            return
        path_counts[step_id] = 1
        step = steps[step_id]
        active = set(active)
        active.add(step_id)
        targets = []
        if isinstance(step.get('next'), str):
            targets.append(step['next'])
        targets.extend(option['next'] for option in step.get('options', []))
        for target in targets:
            visit(target, active)
    visit('observe_brief', set())

    checked = set()
    def check_prediction(step_id: str, predicted: bool) -> None:
        if (step_id, predicted) in checked:
            return
        checked.add((step_id, predicted))
        step = steps[step_id]
        if step['kind'] in ('operation', 'evidence') and not predicted:
            raise ScenarioError(f'step {step_id!r} can reveal evidence before a prediction')
        predicted = predicted or step['kind'] == 'prediction'
        targets = ([step['next']] if isinstance(step.get('next'), str) else [])
        targets.extend(option['next'] for option in step.get('options', []))
        for target in targets:
            check_prediction(target, predicted)
    check_prediction('observe_brief', False)
