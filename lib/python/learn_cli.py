"""Narrow interactive learner CLI integrated behind bin/labs learn."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

import learn_adapters
import learn_schema
import learn_session


def fixture_scenario_path(root: Path) -> Path:
    return root / 'tests' / 'fixtures' / 'interactive' / 'iam-boundary.yaml'


def scenario_paths(root: Path) -> dict[str, Path]:
    base = root / 'tests' / 'fixtures' / 'interactive'
    return {
        'iam-boundary': base / 'iam-boundary.yaml',
        'vpc-traffic-path': base / 'vpc-traffic-path.yaml',
        's3-private-access': base / 's3-private-access.yaml',
    }


def _guided_scenario_paths(root: Path) -> dict[str, Path]:
    base = root / 'tests' / 'fixtures' / 'interactive'
    return {
        'iam-policy-investigation': base / 'iam-policy-investigation.yaml',
        'vpc-network-path-investigation': base / 'vpc-network-path-investigation.yaml',
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='labs learn', allow_abbrev=False,
                                     description='Offline interactive investigation CLI. No AWS calls.')
    sub = parser.add_subparsers(dest='learn_command', required=True, metavar='COMMAND')

    lister = sub.add_parser('list', allow_abbrev=False)
    lister.add_argument('--json', action='store_true')

    starter = sub.add_parser('start', allow_abbrev=False)
    starter.add_argument('scenario_id')
    starter.add_argument('--profile')
    starter.add_argument('--region')
    starter.add_argument('--offline', action='store_true')

    resume = sub.add_parser('resume', allow_abbrev=False)
    resume.add_argument('session_id', nargs='?')

    status = sub.add_parser('status', allow_abbrev=False)
    status.add_argument('session_id', nargs='?')
    status.add_argument('--json', action='store_true')

    report = sub.add_parser('report', allow_abbrev=False)
    report.add_argument('session_id', nargs='?')
    report.add_argument('--output', type=Path)

    reset = sub.add_parser('reset', allow_abbrev=False)
    reset.add_argument('session_id')

    cleanup = sub.add_parser('cleanup', allow_abbrev=False)
    cleanup.add_argument('session_id')
    cleanup.add_argument('--plan', action='store_true')
    cleanup.add_argument('--execute', action='store_true')
    return parser


def command_list(root: Path, args: argparse.Namespace) -> int:
    items = []
    for path in scenario_paths(root).values():
        try:
            scenario = learn_schema.load_scenario(path)
        except learn_schema.ScenarioError as exc:
            print(f'ERROR: {exc}', file=sys.stderr)
            return 2
        items.append({'id': scenario['id'], 'title': scenario['title'], 'week': scenario['week'],
                      'mode': scenario['mode'], 'cost_policy': scenario['cost_policy']})
    if args.json:
        print(json.dumps(items, sort_keys=True))
    else:
        for item in items:
            print(f"{item['id']}  week={item['week']}  mode={item['mode']}  {item['title']}")
    return 0


def _resolve_scenario(root: Path, scenario_id: str) -> tuple[dict[str, Any], Path]:
    path = (fixture_scenario_path(root) if scenario_id == 'iam-boundary'
            else scenario_paths(root).get(scenario_id) or _guided_scenario_paths(root).get(scenario_id))
    if path is None:
        raise learn_session.SessionError(f"unknown scenario id {scenario_id!r}; run 'bin/labs learn list'")
    try:
        scenario = learn_schema.load_scenario(path)
    except learn_schema.ScenarioError as exc:
        raise learn_session.SessionError(str(exc))
    return scenario, path


def _session_scenario(root: Path, session: dict[str, Any]) -> dict[str, Any]:
    scenario, path = _resolve_scenario(root, session['scenario_id'])
    if learn_session.scenario_digest(path) != session.get('scenario_digest'):
        raise learn_session.SessionError('scenario has changed since this session started; cannot safely resume or report')
    return scenario


def _print_status(directory: Path) -> int:
    try:
        session, events = learn_session.load_session(directory)
    except learn_session.SessionError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(f"session={session['session_id']}")
    print(f"scenario={session['scenario_id']} status={session['status']} step={session['current_step']}")
    print(f"events={len(events)} updated={session['updated_at']}")
    return 0


def command_status(root: Path, args: argparse.Namespace) -> int:
    try:
        directory = learn_session.resolve_session(root, args.session_id)
        session, events = learn_session.load_session(directory)
    except learn_session.SessionError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({**session, 'event_count': len(events)}, sort_keys=True))
    else:
        print(f"session={session['session_id']}")
        print(f"scenario={session['scenario_id']} status={session['status']} step={session['current_step']}")
        print(f"events={len(events)} updated={session['updated_at']}")
    return 0


def command_report(root: Path, args: argparse.Namespace) -> int:
    try:
        directory = learn_session.resolve_session(root, args.session_id)
        session, events = learn_session.load_session(directory)
        scenario = _session_scenario(root, session)
    except (learn_session.SessionError, learn_schema.ScenarioError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    markdown = learn_session.report_markdown(session, events, scenario)
    output = args.output or (directory / 'report.md')
    if args.output:
        output = output.resolve()
        if not output.is_absolute():
            output = (directory / output).resolve()
        if root.resolve() == output or root.resolve() in output.parents:
            print('ERROR: report output must be outside the repository', file=sys.stderr)
            return 2
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(markdown, encoding='utf-8')
    print(str(output))
    return 0


def command_reset(root: Path, args: argparse.Namespace) -> int:
    try:
        directory = learn_session.resolve_session(root, args.session_id)
        session, _ = learn_session.load_session(directory)
        if session['status'] == 'completed':
            print('ERROR: reset cannot rewrite completed history; progress reset is recorded as an in-progress pause', file=sys.stderr)
        from_step = session['current_step']
        learn_session.update_checkpoint(directory, session, 'in_progress', 'observe_brief')
        learn_session.append_event(directory, session, 'session_paused', 'observe_brief',
                                   {'reset': True, 'from': from_step, 'to': 'observe_brief'}, 'derived')
        learn_session.update_checkpoint(directory, session, 'in_progress', 'observe_brief')
    except learn_session.SessionError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(f"reset={args.session_id}")
    return 0


def command_cleanup(args: argparse.Namespace) -> int:
    if bool(args.plan) == bool(args.execute):
        print('ERROR: cleanup requires exactly one of --plan or --execute', file=sys.stderr)
        return 2
    print('ERROR: cleanup is not implemented in Phase 1; no resource or AWS cleanup was performed', file=sys.stderr)
    return 2


def _show_interactive_help() -> None:
    print('Controls: help, back, evidence, status, save, quit. Back does not undo revealed evidence.')


def _show_evidence(directory: Path) -> None:
    viewed = [event for event in learn_session.replay_events(directory) if event.get('type') == 'evidence_viewed']
    if not viewed:
        print('No evidence has been revealed yet.')
        return
    evidence_dir = (directory / 'evidence').resolve()
    for event in viewed:
        refs = event.get('evidence_refs', [])
        if len(refs) != 3:
            raise learn_session.SessionError('recorded evidence references are incomplete')
        paths = [(directory / ref).resolve() for ref in refs]
        if any(path.parent != evidence_dir or not path.is_file() for path in paths):
            raise learn_session.SessionError('recorded evidence is missing or outside the evidence directory')
        try:
            metadata = json.loads(paths[2].read_text(encoding='utf-8'))
            output = paths[0].read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise learn_session.SessionError(f'cannot read recorded evidence: {exc}') from exc
        stdout_bytes = paths[0].read_bytes()
        stderr_bytes = paths[1].read_bytes()
        if metadata.get('stdout_sha256') != learn_session.sha256_bytes(stdout_bytes):
            raise learn_session.SessionError('recorded stdout SHA-256 does not match the evidence file')
        if metadata.get('stderr_sha256') != learn_session.sha256_bytes(stderr_bytes):
            raise learn_session.SessionError('recorded stderr SHA-256 does not match the evidence file')
        print(f"Evidence: {event['step']} provenance={event['provenance']} timestamp={event['timestamp']}")
        print(output)
        for limitation in metadata.get('limitations', []):
            print(f'Limitation: {limitation}')


def _prompt_control(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except KeyboardInterrupt:
        raise


def run_interactive(root: Path, directory: Path, scenario: dict[str, Any]) -> int:
    session, events = learn_session.load_session(directory)
    uncertain = learn_session.mark_unresolved_aws_operations(directory, session)
    if uncertain:
        operations = ', '.join(f"{item['step']}:{item['operation']}" for item in uncertain)
        print(f'ERROR: AWS operation outcome is uncertain; reconcile before retrying: {operations}', file=sys.stderr)
        return 2
    steps = scenario['steps']
    current = session['current_step']
    if session['status'] == 'completed':
        print('Session is already complete; use report to review it.')
        return 0
    pending = None
    for event in reversed(events):
        if event.get('type') == 'step_advanced' or (event.get('type') == 'session_paused'
                                                     and event.get('payload', {}).get('reset')):
            break
        if event.get('step') == current and event.get('type') in (
                'choice_recorded', 'prediction_committed', 'reflection_recorded'):
            pending = event
            break
    if pending:
        last = pending
        step = steps[current]
        if last['type'] in ('choice_recorded', 'prediction_committed'):
            option = next((item for item in step.get('options', [])
                           if item['id'] == last['payload'].get('option_id')), None)
            if option is None:
                raise learn_session.SessionError('recorded choice does not match the scenario')
            target = option['next']
            learn_session.append_event(directory, session, 'step_advanced', current,
                                       {'from': current, 'to': target, 'branch': option['id']}, 'derived')
            learn_session.update_checkpoint(directory, session, 'in_progress', target)
            current = target
        elif last['type'] == 'reflection_recorded':
            target = step['next']
            learn_session.append_event(directory, session, 'step_advanced', current,
                                       {'from': current, 'to': target}, 'derived')
            learn_session.update_checkpoint(directory, session, 'in_progress', target)
            current = target
    visited: list[str] = []
    try:
        while True:
            step = steps[current]
            kind = step['kind']
            print('\n' + step['prompt'])

            if kind in ('choice', 'prediction', 'transfer'):
                for option in step['options']:
                    print(f"  {option['id']}: {option['label']}")
                answer = _prompt_control('Choice (or help/back/evidence/status/save/quit): ').strip()
                navigated_back = False
                while answer in ('help', 'back', 'evidence', 'status', 'save', 'quit'):
                    if answer == 'help':
                        _show_interactive_help()
                    elif answer == 'back':
                        print('Back is available only where no committed evidence or external action would be undone.')
                        if any(e.get('type') == 'operation_requested' or e.get('type') == 'evidence_viewed'
                               for e in learn_session.replay_events(directory)):
                            print('Back refused: evidence or an operation at this branch is already committed.')
                        elif not visited:
                            print('Nothing reversible is available at this step.')
                        else:
                            target = visited.pop()
                            learn_session.append_event(directory, session, 'step_advanced', current,
                                                       {'from': current, 'to': target, 'back': True}, 'derived')
                            learn_session.update_checkpoint(directory, session, 'in_progress', target)
                            current = target
                            navigated_back = True
                            break
                    elif answer == 'evidence':
                        _show_evidence(directory)
                    elif answer == 'status':
                        _print_status(directory)
                    elif answer == 'save':
                        learn_session.update_checkpoint(directory, session, 'paused', current)
                        learn_session.append_event(directory, session, 'session_paused', current,
                                                   {'reason': 'explicit_save'}, 'learner_claim')
                        print('Saved. Resume with bin/labs learn resume ' + session['session_id'])
                    else:
                        learn_session.update_checkpoint(directory, session, 'paused', current)
                        learn_session.append_event(directory, session, 'session_paused', current,
                                                   {'reason': 'quit'}, 'learner_claim')
                        print('Session paused and resumable.')
                        return 0
                    answer = _prompt_control('Choice: ').strip()
                if navigated_back:
                    continue
                option = next((o for o in step['options'] if o['id'] == answer), None)
                if option is None:
                    print('Choose one of the listed option IDs.')
                    continue
                event_type = 'prediction_committed' if kind == 'prediction' else 'choice_recorded'
                learn_session.append_event(directory, session, event_type, current,
                                           {'option_id': answer, 'label': option['label']},
                                           'learner_claim')
                visited.append(current)
                next_step = option['next']
                learn_session.append_event(directory, session, 'step_advanced', current,
                                           {'from': current, 'to': next_step, 'branch': answer}, 'derived')
                learn_session.update_checkpoint(directory, session, 'in_progress', next_step)
                current = next_step

            elif kind == 'reflection':
                answer = _prompt_control('Your explanation (or help/back/evidence/status/save/quit): ').strip()
                while answer in ('help', 'back', 'evidence', 'status', 'save', 'quit'):
                    if answer == 'help':
                        _show_interactive_help()
                    elif answer == 'back':
                        print('Back cannot undo a committed branch or revealed evidence.')
                    elif answer == 'evidence':
                        _show_evidence(directory)
                    elif answer == 'status':
                        _print_status(directory)
                    elif answer == 'save':
                        learn_session.update_checkpoint(directory, session, 'paused', current)
                        learn_session.append_event(directory, session, 'session_paused', current,
                                                   {'reason': 'explicit_save'}, 'learner_claim')
                        print('Saved. Resume with bin/labs learn resume ' + session['session_id'])
                    else:
                        learn_session.update_checkpoint(directory, session, 'paused', current)
                        learn_session.append_event(directory, session, 'session_paused', current,
                                                   {'reason': 'quit'}, 'learner_claim')
                        print('Session paused and resumable.')
                        return 0
                    answer = _prompt_control('Your explanation: ').strip()
                if not answer:
                    print('An explanation is required; it may be brief.')
                    continue
                _, redacted = learn_session.redact(answer)
                payload = {'text': answer, 'redacted': redacted}
                if redacted:
                    payload['text'] = learn_session.redact(answer)[0]
                learn_session.append_event(directory, session, 'reflection_recorded', current,
                                           payload, 'learner_claim')
                visited.append(current)
                next_step = step['next']
                learn_session.append_event(directory, session, 'step_advanced', current,
                                           {'from': current, 'to': next_step}, 'derived')
                learn_session.update_checkpoint(directory, session, 'in_progress', next_step)
                current = next_step

            elif kind in ('operation', 'evidence'):
                operation = step['operation']
                events_before = learn_session.replay_events(directory)
                reset_index = max((i for i, e in enumerate(events_before)
                                   if e.get('type') == 'session_paused' and e.get('payload', {}).get('reset')),
                                  default=-1)
                current_events = events_before[reset_index + 1:]
                completed = next((e for e in reversed(current_events)
                                  if e.get('step') == current and e.get('type') == 'operation_completed'
                                  and e.get('payload', {}).get('operation') == operation
                                  and e.get('evidence_refs')
                                  and all((directory / ref).is_file() for ref in e['evidence_refs'])), None)
                if completed:
                    evidence_refs = completed['evidence_refs']
                    if not any(e.get('type') == 'evidence_viewed' and e.get('evidence_refs') == evidence_refs
                               for e in current_events):
                        learn_session.append_event(directory, session, 'evidence_viewed', current,
                                                   {'operation': operation, 'recovered': True},
                                                   completed['provenance'], evidence_refs)
                    print('\n' + (directory / evidence_refs[0]).read_text(encoding='utf-8'))
                else:
                    print(f'Running offline capability: {operation}')
                    learn_session.append_event(directory, session, 'operation_requested', current,
                                               {'operation': operation, 'offline': True}, 'fixture')
                    try:
                        selection_events = learn_session.replay_events(directory)
                        selection_step = step.get('selection_step', 'select_evidence')
                        selected_evidence = next((event.get('payload', {}).get('option_id')
                                                  for event in reversed(selection_events)
                                                  if event.get('type') == 'choice_recorded'
                                                  and event.get('step') == selection_step), None)
                        selected_perturbation = next((event.get('payload', {}).get('option_id')
                                                      for event in reversed(selection_events)
                                                      if event.get('type') == 'choice_recorded'
                                                      and event.get('step') == 'perturbation'), None)
                        stdout, stderr, provenance, meta_extra = learn_adapters.run_adapter(
                            operation, scenario,
                            evidence_choice=selected_evidence,
                            perturbation_choice=selected_perturbation)
                        _, redacted = learn_session.redact(stdout)
                        event_id = str(uuid.uuid4())
                        evidence_refs = learn_session.save_evidence(directory, event_id, operation,
                                                                   stdout, stderr, provenance, meta_extra)
                        learn_session.append_event(directory, session, 'operation_completed', current,
                                                   {'operation': operation,
                                                    'decision': meta_extra.get('baseline') or 'fixture-result'},
                                                   provenance, evidence_refs, event_id)
                        learn_session.append_event(directory, session, 'evidence_viewed', current,
                                                   {'operation': operation, 'redacted': redacted}, provenance,
                                                   evidence_refs)
                    except learn_adapters.AdapterError as exc:
                        print(f'ERROR: {exc}', file=sys.stderr)
                        return 2
                    print('\n' + stdout)
                visited.append(current)
                next_step = step['next']
                learn_session.append_event(directory, session, 'step_advanced', current,
                                           {'from': current, 'to': next_step}, 'derived')
                learn_session.update_checkpoint(directory, session, 'in_progress', next_step)
                current = next_step

            elif kind == 'end':
                learn_session.append_event(directory, session, 'session_completed', current,
                                           {'title': scenario['completion']['report_title']}, 'derived')
                learn_session.update_checkpoint(directory, session, 'completed', current)
                print('\n' + scenario['completion']['summary'])
                return 0
    except KeyboardInterrupt:
        learn_session.update_checkpoint(directory, session, 'paused', current)
        learn_session.append_event(directory, session, 'session_paused', current,
                                   {'reason': 'ctrl-c'}, 'learner_claim')
        print('\nSession paused; resume with bin/labs learn resume ' + session['session_id'])
        return 0


def command_start(root: Path, args: argparse.Namespace) -> int:
    try:
        scenario, scenario_path = _resolve_scenario(root, args.scenario_id)
        if scenario['mode'] != 'offline':
            raise learn_session.SessionError('only offline scenarios are available in Phase 1')
        session, directory = learn_session.create_session(root, scenario['id'], scenario_path,
                                                         args.profile, args.region, True)
        print(f"Session: {session['session_id']} (offline fixture only)")
        print(scenario['objective'])
        return run_interactive(root, directory, scenario)
    except learn_session.SessionError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2


def command_resume(root: Path, args: argparse.Namespace) -> int:
    try:
        directory = learn_session.resolve_session(root, args.session_id)
        session, _ = learn_session.load_session(directory)
        scenario = _session_scenario(root, session)
        print(f"Resuming session {session['session_id']} at {session['current_step']}")
        return run_interactive(root, directory, scenario)
    except learn_session.SessionError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2


def main(argv: list[str], root: Path) -> int:
    args = build_parser().parse_args(argv)
    if args.learn_command == 'list':
        return command_list(root, args)
    if args.learn_command == 'start':
        return command_start(root, args)
    if args.learn_command == 'resume':
        return command_resume(root, args)
    if args.learn_command == 'status':
        return command_status(root, args)
    if args.learn_command == 'report':
        return command_report(root, args)
    if args.learn_command == 'reset':
        return command_reset(root, args)
    if args.learn_command == 'cleanup':
        return command_cleanup(args)
    return 2
