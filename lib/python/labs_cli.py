"""Offline lab discovery commands behind bin/labs: ``list`` and ``show``.

Reads lab definitions through the shared loader and prints them. It never runs a
lab script, never contacts AWS and never writes files. Execution stays with
bin/run-labs, which has its own explicit ``--run`` opt-in.
"""
from __future__ import annotations

import argparse
import fnmatch
import sys
from dataclasses import dataclass
from pathlib import Path

import labs
import learn_cli

NOT_AUTHORIZATION = ('Metadata declares intended limits; it does not authorize execution. '
                     'Read the README before running anything.')


@dataclass(frozen=True)
class Filter:
    """A CLI filter mapped to one metadata field."""
    option: str
    field: str
    help: str
    repeatable: bool = False   # list fields: every given value must be present (AND)

    @property
    def dest(self) -> str:
        return self.option.lstrip('-').replace('-', '_')


FILTERS = (
    Filter('--tag', 'topics', 'Require a topics entry; repeatable (all must match)', repeatable=True),
    Filter('--service', 'services', 'Require a services entry; repeatable (all must match)', repeatable=True),
    Filter('--domain', 'learning.domains', 'Require a learning.domains entry; repeatable (all must match)',
           repeatable=True),
    Filter('--status', 'status', 'Match status'),
    Filter('--cost', 'execution.cost', 'Match execution.cost'),
    Filter('--mutation', 'execution.mutation', 'Match execution.mutation'),
    Filter('--account-context', 'execution.account_context', 'Match execution.account_context'),
)

HELP_EPILOG = '''\
EXAMPLES (any directory; the repository is the one holding bin/labs)
  bin/labs list                                    All valid labs, runnable or not
  bin/labs list --runnable --mutation read-only    Read-only labs with scripts/run.sh
  bin/labs list --tag regions --tag zone-id        Labs having both topics
  bin/labs list --domain secure-architectures
  bin/labs show iam-policy-evaluation              Metadata and README location

HOW SELECTION WORKS
  Labs are found through labs/**/lab.yaml; nesting is allowed.
  Filters match exact metadata values. Different filters combine with AND;
  repeating --tag, --service or --domain requires ALL given values.
  Invalid definitions (YAML, schema, duplicate id) never match and are
  reported on stderr; the exit status is then 1.

SAFETY
  Discovery is offline and read-only: it never runs lab scripts, never calls
  AWS and never writes files. To execute, review the lab README and use
  bin/run-labs, which requires an explicit --run.
'''


def build_parser(schema: dict) -> argparse.ArgumentParser:
    # allow_abbrev=False everywhere: '--run' must never be accepted as a prefix of '--runnable'.
    parser = argparse.ArgumentParser(
        prog='labs', formatter_class=argparse.RawDescriptionHelpFormatter, epilog=HELP_EPILOG,
        allow_abbrev=False, description='Discover AWS learning labs offline. Never runs labs or calls AWS.')
    parser.add_argument('--root', type=Path, metavar='PATH',
                        help='Repository root (default: the repository containing bin/labs)')
    commands = parser.add_subparsers(dest='command', required=True, metavar='COMMAND')

    lister = commands.add_parser('list', help='List valid labs, optionally filtered', allow_abbrev=False,
                                 description='List valid labs as a compact table, optionally filtered.')
    for spec in FILTERS:
        if spec.repeatable:
            lister.add_argument(spec.option, action='append', default=[], metavar='VALUE', help=spec.help)
        else:
            lister.add_argument(spec.option, choices=schema_enum(schema, spec.field), metavar='VALUE',
                                help=f'{spec.help}: {", ".join(schema_enum(schema, spec.field))}')
    lister.add_argument('--runnable', action='store_true', help='Only labs that ship scripts/run.sh')
    lister.add_argument('--match', metavar='GLOB', help='Shell-style glob on lab id or path below labs/')

    shower = commands.add_parser('show', help='Show one lab by id', allow_abbrev=False,
                                 description='Show one lab by id.')
    shower.add_argument('id', help='Lab id, as printed by "labs list"')

    learn = commands.add_parser('learn', help='Run the offline interactive investigation CLI',
                                allow_abbrev=False,
                                description='Offline interactive investigation CLI. No AWS calls.')
    learn_sub = learn.add_subparsers(dest='learn_command', required=True, metavar='COMMAND')
    learn_sub.add_parser('list', help='List interactive investigations', allow_abbrev=False).add_argument('--json', action='store_true')

    starter = learn_sub.add_parser('start', help='Start an interactive investigation', allow_abbrev=False)
    starter.add_argument('scenario_id')
    starter.add_argument('--profile')
    starter.add_argument('--region')
    starter.add_argument('--offline', action='store_true')

    resume = learn_sub.add_parser('resume', help='Resume a session', allow_abbrev=False)
    resume.add_argument('session_id', nargs='?')

    status = learn_sub.add_parser('status', help='Show session status', allow_abbrev=False)
    status.add_argument('session_id', nargs='?')
    status.add_argument('--json', action='store_true')

    report = learn_sub.add_parser('report', help='Write a Markdown report', allow_abbrev=False)
    report.add_argument('session_id', nargs='?')
    report.add_argument('--output', type=Path)

    reset = learn_sub.add_parser('reset', help='Reset progress without AWS cleanup', allow_abbrev=False)
    reset.add_argument('session_id')

    cleanup = learn_sub.add_parser('cleanup', help='Cleanup is unavailable in Phase 1', allow_abbrev=False)
    cleanup.add_argument('session_id')
    cleanup.add_argument('--plan', action='store_true')
    cleanup.add_argument('--execute', action='store_true')
    return parser


def schema_enum(schema: dict, field: str) -> list[str]:
    """Allowed values of a dotted schema field, so CLI choices follow the schema."""
    node = schema
    for part in field.split('.'):
        node = node['properties'][part]
    return list(node['enum'])


def matches(record: labs.LabRecord, args: argparse.Namespace) -> bool:
    if not record.valid:
        return False
    for spec in FILTERS:
        wanted = getattr(args, spec.dest)
        present = record.values(spec.field)
        if spec.repeatable and any(value not in present for value in wanted):
            return False
        if not spec.repeatable and wanted is not None and wanted not in present:
            return False
    if args.runnable and not record.runnable:
        return False
    if args.match:
        below_labs = record.relative_directory.removeprefix(labs.LABS_DIR + '/')
        if not (fnmatch.fnmatch(record.id, args.match) or fnmatch.fnmatch(below_labs, args.match)):
            return False
    return True


def report_invalid(records: list[labs.LabRecord]) -> bool:
    """Print every invalid definition to stderr. Returns True when any exists."""
    invalid = [r for r in records if not r.valid]
    for record in invalid:
        location = record.definition.relative_to(record.root).as_posix()
        for error in record.all_errors:
            print(f'INVALID: {location}: {error}', file=sys.stderr)
    if invalid:
        print(f'{len(invalid)} invalid lab definition(s) excluded from discovery; '
              'run bin/validate-labs for the full report.', file=sys.stderr)
    return bool(invalid)


def print_table(rows: list[tuple[str, ...]]) -> None:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]) - 1)]
    for row in rows:
        cells = [cell.ljust(width) for cell, width in zip(row, widths)] + [row[-1]]
        print('  '.join(cells).rstrip())


def command_list(records: list[labs.LabRecord], args: argparse.Namespace) -> int:
    selected = [r for r in records if matches(r, args)]
    if selected:
        header = ('ID', 'STATUS', 'RUN', 'MUTATION', 'COST', 'TITLE')
        print_table([header] + [(r.id, r.data['status'], 'yes' if r.runnable else 'no',
                                 r.data['execution']['mutation'], r.data['execution']['cost'],
                                 r.data['title']) for r in selected])
        print()
        runnable = sum(r.runnable for r in selected)
        print(f'{len(selected)} lab(s) listed, {runnable} runnable. Discovery only: nothing was executed.')
    else:
        print('No labs match the given filters.')
    return 1 if report_invalid(records) else 0


def command_show(records: list[labs.LabRecord], lab_id: str) -> int:
    candidates = [r for r in records if r.id == lab_id]
    if not candidates:
        print(f"unknown lab id '{lab_id}'; run 'bin/labs list' to see valid ids", file=sys.stderr)
        report_invalid(records)
        return 1
    if len(candidates) > 1 or not candidates[0].valid:
        print(f"lab id '{lab_id}' cannot be shown because its definition is invalid:", file=sys.stderr)
        for candidate in candidates:
            location = candidate.definition.relative_to(candidate.root).as_posix()
            for error in candidate.all_errors:
                print(f'  {location}: {error}', file=sys.stderr)
        return 1

    record = candidates[0]
    data, execution = record.data, record.data['execution']
    readme = record.readme.relative_to(record.root).as_posix()
    if record.runnable:
        below_labs = record.relative_directory.removeprefix(labs.LABS_DIR + '/')
        runnable = f'yes (scripts/run.sh); execute only via: bin/run-labs --match {below_labs} --run'
    else:
        runnable = 'no (no scripts/run.sh)'

    def joined(field: str) -> str:
        return ', '.join(record.values(field)) or '(none)'

    fields = [
        ('id', data['id']),
        ('title', data['title']),
        ('status', data['status']),
        ('type', data['type']),
        ('location', record.relative_directory),
        ('readme', readme if record.readme.is_file() else f'{readme} (missing)'),
        ('runnable', runnable),
        ('services', joined('services')),
        ('topics', joined('topics')),
        ('domains', joined('learning.domains')),
        ('prerequisites', joined('learning.prerequisites')),
        ('account context', execution['account_context']),
        ('mutation', execution['mutation']),
        ('cost', execution['cost']),
        ('cleanup', execution['cleanup']),
        ('runtime deps', joined('dependencies.runtime')),
        ('produces', joined('dependencies.produces')),
        ('consumes', joined('dependencies.consumes')),
    ]
    for name, value in fields:
        print(f'{name + ":":<17} {value}')
    print()
    print(NOT_AUTHORIZATION)
    return 0


def main(argv: list[str] | None = None, default_root: Path | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    root_hint = Path(default_root or Path.cwd())
    # The schema drives the CLI choices, so load it before parsing arguments.
    pre = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    pre.add_argument('--root', type=Path)
    known, _ = pre.parse_known_args(argv)
    root = (known.root or root_hint).resolve()
    try:
        schema = labs.load_schema(root)
    except labs.LoaderError as exc:
        print(f'labs: {exc}', file=sys.stderr)
        return 2
    args = build_parser(schema).parse_args(argv)
    if args.command == 'learn':
        return learn_cli.main(argv[argv.index('learn') + 1:], root)
    records = labs.discover(root)
    if args.command == 'list':
        return command_list(records, args)
    return command_show(records, args.id)
