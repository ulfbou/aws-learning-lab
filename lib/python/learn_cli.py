"""Narrow interactive learner CLI integrated behind bin/labs learn."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import learn_adapters
import learn_schema
import learn_session


def fixture_scenario_path(root: Path) -> Path:
    return root / 'tests' / 'fixtures' / 'interactive' / 'iam-boundary.yaml'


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
    path = fixture_scenario_path(root)
    try:
        scenario = learn_schema.load_scenario(path)
    except learn_schema.ScenarioError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    item = {'id': scenario['id'], 'title': scenario['title'], 'week': scenario['week'],
            'mode': scenario['mode'], 'cost_policy': scenario['cost_policy']}
    if args.json:
        print(json.dumps([item], sort_keys=True))
    else:
        print(f"{item['id']}  week={item['week']}  mode={item['mode']}  {item['title']}")
    return 0


def _resolve_scenario(root: Path, scenario_id: str) -> tuple[dict[str, Any], Path]:
    path = fixture_scenario_path(root)
    try:
        scenario = learn_schema.load_scenario(path)
    except learn_schema.ScenarioError as exc:
        raise learn_session.SessionError(str(exc))
    if scenario['id'] != scenario_id:
        raise learn_session.SessionError(f"unknown scenario id {scenario_id!r}; run 'bin/labs learn list'")
    return scenario, path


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
        scenario, _ = _resolve_scenario(root, session['scenario_id'])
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


def _prompt_control(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except KeyboardInterrupt:
        raise


def run_interactive(root: Path, directory: Path, scenario: dict[str, Any]) -> int:
    session, events = learn_session.load_session(directory)
    steps = scenario['steps']
    current = session['current_step']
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
                while answer in ('help', 'back', 'evidence', 'status', 'save', 'quit'):
                    if answer == 'help':
                        _show_interactive_help()
                    elif answer == 'back':
                        print('Back is not available before a fixed branch has been committed; it cannot undo revealed evidence.')
                    elif answer == 'evidence':
                        print('No evidence has been revealed until an evidence or operation step completes.')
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
                answer = _prompt_control('Your explanation (or help/status/save/quit): ').strip()
                while answer in ('help', 'status', 'save', 'quit'):
                    if answer == 'help':
                        _show_interactive_help()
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
                already_completed = any(e.get('step') == current and e.get('type') == 'operation_completed'
                                        and e.get('payload', {}).get('operation') == operation for e in events_before)
                if already_completed:
                    print('Offline operation already completed; using the recorded navigation to continue.')
                else:
                    print(f'Running offline capability: {operation}')
                    learn_session.append_event(directory, session, 'operation_requested', current,
                                               {'operation': operation, 'offline': True}, 'fixture')
                    try:
                        stdout, stderr, provenance, meta_extra = learn_adapters.run_adapter(operation, scenario)
                        _, redacted = learn_session.redact(stdout)
                        temp_event = learn_session.append_event(directory, session, 'operation_completed', current,
                                                               {'operation': operation,
                                                                'decision': meta_extra.get('baseline') or 'fixture-result'},
                                                               provenance)
                        evidence_refs = learn_session.save_evidence(directory, temp_event['event_id'], operation,
                                                                   stdout, stderr, provenance, meta_extra)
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
        scenario, _ = _resolve_scenario(root, session['scenario_id'])
        learn_session.update_checkpoint(directory, session, 'in_progress', session['current_step'])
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
