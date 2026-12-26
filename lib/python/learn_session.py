"""External, append-only session and evidence persistence for learn CLI."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


class SessionError(Exception):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def session_base(repository: Path) -> Path:
    base = os.environ.get('COLLAB_DOWNLOAD')
    resolved = Path(base).resolve() if base else (repository.resolve().parent / '.dx').resolve()
    root = (resolved / 'labs' / 'sessions').resolve()
    if repository.resolve() == root or repository.resolve() in root.parents:
        raise SessionError('session destination must be outside the repository')
    return root


def ensure_safe_base(repository: Path) -> Path:
    base = session_base(repository)
    base.mkdir(parents=True, exist_ok=True)
    return base


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scenario_digest(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def atomic_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(data, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, path)


def create_session(repository: Path, scenario_id: str, scenario_path: Path,
                   profile: str | None, region: str | None, offline: bool) -> tuple[dict[str, Any], Path]:
    base = ensure_safe_base(repository)
    session_id = str(uuid.uuid4())
    directory = base / session_id
    directory.mkdir(parents=False, exist_ok=False)
    (directory / 'evidence').mkdir()
    session = {
        'version': 1,
        'session_id': session_id,
        'scenario_id': scenario_id,
        'scenario_digest': scenario_digest(scenario_path),
        'created_at': utc_now(),
        'updated_at': utc_now(),
        'status': 'paused',
        'current_step': 'observe_brief',
        'selected_profile': profile,
        'selected_region': region,
        'offline': offline,
    }
    atomic_json(directory / 'session.json', session)
    (directory / 'events.jsonl').touch()
    append_event(directory, session, 'session_started', 'observe_brief', {
        'scenario_id': scenario_id,
        'scenario_digest': session['scenario_digest'],
        'offline': offline,
    }, 'fixture')
    session['status'] = 'in_progress'
    session['updated_at'] = utc_now()
    atomic_json(directory / 'session.json', session)
    append_event(directory, session, 'step_advanced', 'observe_brief', {
        'from': None,
        'to': 'observe_brief',
    }, 'derived')
    return session, directory


def append_event(directory: Path, session: dict[str, Any], event_type: str, step: str,
                 payload: dict[str, Any], provenance: str,
                 evidence_refs: list[str] | None = None, event_id: str | None = None) -> dict[str, Any]:
    events = replay_events(directory)
    sequence = events[-1]['sequence'] + 1 if events else 1
    event = {
        'event_id': event_id or str(uuid.uuid4()),
        'sequence': sequence,
        'timestamp': utc_now(),
        'step': step,
        'type': event_type,
        'payload': payload,
        'provenance': provenance,
        'evidence_refs': evidence_refs or [],
    }
    with (directory / 'events.jsonl').open('a', encoding='utf-8', newline='\n') as handle:
        handle.write(json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n')
        handle.flush()
        os.fsync(handle.fileno())
    session['updated_at'] = event['timestamp']
    return event


def replay_events(directory: Path) -> list[dict[str, Any]]:
    path = directory / 'events.jsonl'
    if not path.is_file():
        raise SessionError('events.jsonl is missing')
    events = []
    corrupted = []
    lines = path.read_text(encoding='utf-8').splitlines()
    nonblank_indexes = [index for index, raw in enumerate(lines, start=1) if raw]
    last_record_line = nonblank_indexes[-1] if nonblank_indexes else 0
    for line_number, raw in enumerate(lines, start=1):
        if not raw:
            continue
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            corrupted.append((line_number, raw))
            continue
        required = {'sequence', 'type', 'payload'}
        if not isinstance(event, dict) or not required.issubset(event) or not isinstance(event['payload'], dict):
            corrupted.append((line_number, raw))
            continue
        events.append(event)
    if corrupted:
        trailing_records = [(line_number, raw) for line_number, raw in corrupted if line_number == last_record_line]
        interior_records = [(line_number, raw) for line_number, raw in corrupted if line_number != last_record_line]

        def append_quarantine(filename: str, records: list[tuple[int, str]]) -> None:
            quarantine = directory / filename
            existing = set()
            if quarantine.exists():
                for existing_raw in quarantine.read_text(encoding='utf-8').splitlines():
                    if existing_raw:
                        try:
                            existing.add(json.dumps(json.loads(existing_raw), sort_keys=True, separators=(',', ':')))
                        except json.JSONDecodeError:
                            existing.add(existing_raw)
            with quarantine.open('a', encoding='utf-8', newline='\n') as handle:
                for line_number, raw in records:
                    record = json.dumps({'line_number': line_number, 'raw': raw}, sort_keys=True, separators=(',', ':'))
                    if record not in existing:
                        handle.write(record + '\n')
                        existing.add(record)

        if interior_records:
            append_quarantine('events.interior-corrupted.jsonl', interior_records)
        if trailing_records:
            append_quarantine('events.truncated.jsonl', trailing_records)
        if interior_records and trailing_records:
            raise SessionError('corrupted interior and trailing event records preserved in separate quarantine files')
        if trailing_records:
            raise SessionError('corrupted trailing event record detected and preserved in events.truncated.jsonl')
        raise SessionError('corrupted interior event record detected and preserved in events.interior-corrupted.jsonl')
    expected = 1
    seen_requested = set()
    seen_completed = set()
    for event in events:
        if event.get('sequence') != expected:
            raise SessionError(f'non-monotonic event sequence: expected {expected}, got {event.get("sequence")}')
        if event.get('provenance') is not None and event.get('provenance') not in ('aws_observed', 'aws_simulated', 'fixture', 'learner_claim', 'derived'):
            raise SessionError(f'invalid provenance enum in event sequence {expected}')
        event_type = event.get('type')
        payload = event.get('payload', {})
        operation = payload.get('operation')
        key = (event.get('step'), operation)
        if event_type == 'operation_requested':
            seen_requested.add(key)
        elif event_type == 'operation_completed':
            if operation and event.get('evidence_refs') and key not in seen_requested:
                raise SessionError(f'operation_completed precedes operation_requested at event sequence {expected}')
            seen_completed.add(key)
        elif event_type == 'evidence_viewed':
            if operation and key not in seen_completed and event.get('evidence_refs'):
                raise SessionError(f'evidence_viewed precedes operation completion at event sequence {expected}')
        expected += 1
    return events


def load_session(directory: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    session_path = directory / 'session.json'
    if not session_path.is_file():
        raise SessionError('session.json is missing')
    try:
        session = json.loads(session_path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionError(f'cannot read session checkpoint: {exc}') from exc
    events = replay_events(directory)
    for event in events:
        payload = event.get('payload', {})
        if event.get('type') == 'step_advanced' and isinstance(payload.get('to'), str):
            session['current_step'] = payload['to']
            session['status'] = 'in_progress'
        elif event.get('type') in ('session_paused', 'operation_uncertain'):
            if event.get('type') == 'session_paused' and payload.get('reset') and isinstance(payload.get('to'), str):
                session['current_step'] = payload['to']
                session['status'] = 'in_progress'
            else:
                session['status'] = 'paused'
        elif event.get('type') == 'session_completed':
            session['status'] = 'completed'
    return session, events


def update_checkpoint(directory: Path, session: dict[str, Any], status: str,
                      current_step: str) -> None:
    session['status'] = status
    session['current_step'] = current_step
    session['updated_at'] = utc_now()
    atomic_json(directory / 'session.json', session)


def resolve_session(repository: Path, session_id: str | None) -> Path:
    base = ensure_safe_base(repository)
    if session_id:
        try:
            if str(uuid.UUID(session_id)) != session_id:
                raise ValueError('not canonical')
        except (ValueError, AttributeError) as exc:
            raise SessionError('session ID must be a canonical UUID') from exc
        candidate = (base / session_id).resolve()
        if candidate.parent != base or not candidate.is_dir():
            raise SessionError(f'unknown session id {session_id!r}')
        return candidate
    candidates = sorted(p for p in base.iterdir()
                        if p.resolve().parent == base and p.is_dir() and (p / 'session.json').is_file())
    if not candidates:
        raise SessionError('no sessions exist; start one with bin/labs learn start iam-boundary --offline')
    if len(candidates) > 1:
        active = []
        for candidate in candidates:
            try:
                session, _ = load_session(candidate)
                if session.get('status') in ('in_progress', 'paused'):
                    active.append(candidate.name)
            except SessionError:
                pass
        if len(active) == 1:
            return base / active[0]
        raise SessionError('ambiguous session selection; provide one session ID')
    return candidates[0]


def redact(text: str) -> tuple[str, bool]:
    import re
    patterns = (
        r'(?i)(aws_access_key_id|aws_secret_access_key|aws_session_token)\s*[=:]\s*[^\s,]+',
        r'AKIA[0-9A-Z]{16}',
    )
    redacted = text
    changed = False
    for pattern in patterns:
        replacement = '<redacted>'
        updated = re.sub(pattern, replacement, redacted)
        changed = changed or updated != redacted
        redacted = updated
    return redacted, changed


def record_aws_operation_request(directory: Path, session: dict[str, Any], step: str,
                                 operation: str, argv: list[str]) -> dict[str, Any] | None:
    events = replay_events(directory)
    key = (step, operation)
    for event in events:
        payload = event.get('payload', {})
        if event.get('type') == 'operation_requested' and (event.get('step'), payload.get('operation')) == key:
            return event
    return append_event(directory, session, 'operation_requested', step,
                        {'operation': operation,
                         'argv': argv,
                         'profile': session.get('selected_profile'),
                         'region': session.get('selected_region'),
                         'uncertain_outcome': False},
                        'aws_simulated' if session.get('offline') else 'aws_observed')


def _record_uncertain_operation(directory: Path, session: dict[str, Any], step: str,
                                operation: str, provenance: str, reason: str) -> dict[str, Any]:
    events = replay_events(directory)
    key = (step, operation)
    already_uncertain = any(
        (event.get('type') == 'operation_uncertain'
         or event.get('type') == 'session_paused'
         and event.get('payload', {}).get('reason') == 'uncertain_external_operation')
        and (event.get('step'), event.get('payload', {}).get('operation')) == key
        for event in events)
    if not already_uncertain:
        append_event(directory, session, 'operation_uncertain', step,
                     {'operation': operation, 'reason': reason, 'uncertain_outcome': True}, provenance)
        append_event(directory, session, 'session_paused', step,
                     {'reason': 'uncertain_external_operation', 'operation': operation,
                      'uncertain_outcome': True}, provenance)
    return {'step': step, 'operation': operation}


def mark_unresolved_aws_operations(directory: Path, session: dict[str, Any]) -> list[dict[str, Any]]:
    events = replay_events(directory)
    requested = {}
    completed = set()
    uncertain = set()
    for event in events:
        payload = event.get('payload', {})
        event_type = event.get('type')
        provenance = event.get('provenance')
        is_aws_event = provenance in ('aws_observed', 'aws_simulated')
        is_uncertain_pause = (event_type == 'session_paused'
                              and payload.get('reason') == 'uncertain_external_operation')
        if is_aws_event and (event_type in ('operation_requested', 'operation_completed', 'operation_uncertain')
                             or is_uncertain_pause):
            step = event.get('step')
            operation = payload.get('operation')
            if not isinstance(step, str) or not isinstance(operation, str):
                raise SessionError('invalid AWS operation event; step and operation must be strings')
            key = (step, operation)
            if event_type == 'operation_requested':
                requested.setdefault(key, event)
            elif event_type == 'operation_completed':
                completed.add(key)
            else:
                uncertain.add(key)
    for key, request in requested.items():
        if key not in completed and key not in uncertain:
            _record_uncertain_operation(directory, session, key[0], key[1],
                                        request.get('provenance', 'aws_observed'),
                                        'interrupted_after_request')
            uncertain.add(key)
    return [{'step': step, 'operation': operation}
            for step, operation in sorted(uncertain) if operation is not None]


def aws_request_callback(directory: Path, session: dict[str, Any], step: str) -> Callable[..., Any]:
    def record_request(operation: str, argv: list[str]) -> None:
        events = replay_events(directory)
        key = (step, operation)
        previous = next((event for event in events
                         if event.get('type') == 'operation_requested'
                         and (event.get('step'), event.get('payload', {}).get('operation')) == key), None)
        if previous is not None:
            states = mark_unresolved_aws_operations(directory, session)
            if any(item['step'] == step and item['operation'] == operation for item in states):
                raise SessionError(f'not repeating AWS operation with an uncertain outcome: {operation}')
            if any(event.get('type') == 'operation_completed'
                   and (event.get('step'), event.get('payload', {}).get('operation')) == key
                   for event in events):
                raise SessionError(f'not repeating completed AWS operation: {operation}')
            raise SessionError(f'not repeating AWS operation with a pending request: {operation}')
        record_aws_operation_request(directory, session, step, operation, argv)
    return record_request


def aws_completion_callback(directory: Path, session: dict[str, Any], step: str) -> Callable[..., Any]:
    def record_completion(evidence: Any) -> None:
        record_aws_operation_completion(directory, session, step, evidence)
    return record_completion


def record_aws_operation_completion(directory: Path, session: dict[str, Any], step: str,
                                    evidence: Any) -> dict[str, Any] | None:
    events = replay_events(directory)
    key = (step, evidence.operation)
    for event in events:
        payload = event.get('payload', {})
        if event.get('type') == 'operation_completed' and (event.get('step'), payload.get('operation')) == key:
            return event
    if evidence.timeout:
        provenance = 'aws_simulated' if session.get('offline') else 'aws_observed'
        _record_uncertain_operation(directory, session, step, evidence.operation, provenance,
                                    'timeout_or_cancellation')
        return None
    event_id = str(uuid.uuid4())
    refs = save_adapter_evidence(directory, event_id, evidence)
    return append_event(directory, session, 'operation_completed', step,
                        {'operation': evidence.operation,
                         'exit_code': evidence.exit_code,
                         'error_class': evidence.error_class,
                         'outcome': 'completed',
                         'uncertain_outcome': False},
                        'aws_simulated' if session.get('offline') else 'aws_observed', refs)


def record_aws_adapter_result(directory: Path, session: dict[str, Any], step: str,
                             result: Any) -> list[dict[str, Any]]:
    """Persist a completed adapter result without repeating an existing external request."""
    recorded = []
    request = record_aws_operation_request(directory, session, step,
                                           result.preflight.operation,
                                           result.preflight.argv)
    if request:
        recorded.append(request)
    completed = record_aws_operation_completion(directory, session, step, result.preflight)
    if completed:
        recorded.append(completed)
    if result.operation is not None:
        target_request = record_aws_operation_request(directory, session, step,
                                                      result.operation.operation,
                                                      result.operation.argv)
        if target_request:
            recorded.append(target_request)
        target_completed = record_aws_operation_completion(directory, session, step, result.operation)
        if target_completed:
            recorded.append(target_completed)
            if target_completed.get('evidence_refs'):
                recorded.append(append_event(directory, session, 'evidence_viewed', step,
                                             {'operation': result.operation.operation,
                                              'recovered': False},
                                             'aws_simulated' if not result.allowed_live else 'aws_observed',
                                             target_completed['evidence_refs']))
    return recorded


def save_adapter_evidence(directory: Path, event_id: str, evidence: Any) -> list[str]:
    import aws_adapters
    return aws_adapters.save_evidence(directory, event_id, evidence)


def save_evidence(directory: Path, event_id: str, operation: str, stdout: str,
                  stderr: str, provenance: str, metadata_extra: dict[str, Any],
                  exit_code: int = 0, timeout: bool = False) -> list[str]:
    evidence_dir = directory / 'evidence'
    stdout, stdout_redacted = redact(stdout)
    stderr, stderr_redacted = redact(stderr)
    stdout_bytes = stdout.encode('utf-8')
    stderr_bytes = stderr.encode('utf-8')
    (evidence_dir / f'{event_id}.stdout.txt').write_bytes(stdout_bytes)
    (evidence_dir / f'{event_id}.stderr.txt').write_bytes(stderr_bytes)
    meta = {
        'event_id': event_id,
        'operation': operation,
        'provenance': provenance,
        'started_at': utc_now(),
        'ended_at': utc_now(),
        'exit_code': exit_code,
        'timeout': timeout,
        'stdout_sha256': sha256_bytes(stdout_bytes),
        'stderr_sha256': sha256_bytes(stderr_bytes),
        'redacted': stdout_redacted or stderr_redacted,
        'limitations': ['Offline fixture evidence; it does not prove live AWS behavior.'],
    }
    meta.update(metadata_extra)
    (evidence_dir / f'{event_id}.meta.json').write_text(json.dumps(meta, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    return [f'evidence/{event_id}.stdout.txt', f'evidence/{event_id}.stderr.txt', f'evidence/{event_id}.meta.json']


def report_markdown(session: dict[str, Any], events: list[dict[str, Any]], scenario: dict[str, Any]) -> str:
    lines = [f'# {scenario["title"]}', '', f'Session: `{session["session_id"]}`',
             f'Scenario: `{session["scenario_id"]}`', f'Status: `{session["status"]}`',
             f'Offline: `{str(session["offline"]).lower()}`', '', '## Prediction and choice record', '']
    prediction_types = ('prediction_committed', 'choice_recorded')
    for event in events:
        if event['type'] in prediction_types:
            lines.append(f'- **{event["type"]}** ({event["step"]}) at `{event["timestamp"]}`')
            lines.append(f'  - `{json.dumps(event["payload"], sort_keys=True)}`')
    lines += ['', '## Evidence and revision record', '']
    for event in events:
        if event['type'] in ('operation_requested', 'operation_completed', 'operation_uncertain', 'evidence_viewed', 'reflection_recorded'):
            lines.append(f'- **{event["type"]}** ({event["step"]}) at `{event["timestamp"]}` — `{event["provenance"]}`')
            lines.append(f'  - `{json.dumps(event["payload"], sort_keys=True)}`')
            if event.get('evidence_refs'):
                lines.append('  - Evidence: ' + ', '.join(f'`{ref}`' for ref in event['evidence_refs']))
    lines += ['', '## Transfer record', '']
    transfer_events = [event for event in events if event['step'] in ('transfer', 'transfer_reflection')]
    if transfer_events:
        for event in transfer_events:
            if event['type'] in ('choice_recorded', 'prediction_committed', 'reflection_recorded'):
                lines.append(f'- **{event["type"]}** ({event["step"]}) at `{event["timestamp"]}`')
                lines.append(f'  - `{json.dumps(event["payload"], sort_keys=True)}`')
    else:
        lines.append('- No transfer event recorded.')
    lines += ['', '## Event provenance', '']
    for event in events:
        lines.append(f'- `{event["sequence"]}` **{event["type"]}** at `{event["timestamp"]}` — `{event["provenance"]}`')
    lines += ['', '## Evidence limitations', '']
    for limitation in scenario.get('fixture', {}).get('limitations', []):
        lines.append(f'- {limitation}')
    lines += ['', '## Completion', '', str(scenario.get('completion', {}).get('summary', '')),
               '', 'Completion does not claim mastery.']
    return '\n'.join(lines) + '\n'
