"""Increment 0a: characterize bin/run-labs as it behaves today.

bin/run-labs is frozen by decision (Option A). These tests pin its current
selection, filtering, safeguards, output and exit codes so any accidental change
is caught. Tests named ``test_quirk_*`` record questionable current behavior; they
document what happens, not what is desired.
"""
from __future__ import annotations

import json

import pytest

from conftest import SAFE_SCRIPT, lab_metadata, run_tool, write_lab


def preview(repo, *args):
    return run_tool('run-labs', '--root', repo, *args)


def listed(result) -> list[str]:
    """Lab paths from the preview listing (lines indented by two spaces)."""
    return [line.split()[0] for line in result.stdout.splitlines() if line.startswith('  ')]


@pytest.fixture
def two_runnable(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', topics=['regions', 'zones'], services=['ec2']), script=SAFE_SCRIPT)
    write_lab(repo, 'beta', lab_metadata('beta', topics=['regions'], services=['s3'], status='runnable',
                                         execution__cost='negligible-expected'), script=SAFE_SCRIPT)
    write_lab(repo, 'docs-only', lab_metadata('docs-only'))
    return repo


def test_preview_lists_only_labs_with_run_script(two_runnable):
    result = preview(two_runnable)
    assert result.returncode == 0
    assert listed(result) == ['alpha', 'beta']
    assert 'Matching runnable labs: 2' in result.stdout
    assert result.stdout.rstrip().endswith('Preview only. Add --run to execute.')


def test_preview_line_format(two_runnable):
    line = next(l for l in preview(two_runnable).stdout.splitlines() if l.startswith('  alpha'))
    assert line == '  alpha  status=draft  mutation=read-only  cost=zero-expected  topics=regions,zones'


def test_preview_never_executes(two_runnable):
    preview(two_runnable)
    assert not list(two_runnable.rglob('ran.marker'))


@pytest.mark.parametrize('args, expected', [
    (['--tag', 'regions'], ['alpha', 'beta']),
    (['--tag', 'regions', '--tag', 'zones'], ['alpha']),       # repeated filter = AND
    (['--tag', 'region'], []),                                 # exact, not substring
    (['--service', 'ec2'], ['alpha']),
    (['--status', 'runnable'], ['beta']),
    (['--cost', 'negligible-expected'], ['beta']),
    (['--mutation', 'read-only'], ['alpha', 'beta']),
    (['--tag', 'regions', '--service', 's3'], ['beta']),      # different filters = AND
    (['--match', 'al*'], ['alpha']),
])
def test_filters(two_runnable, args, expected):
    assert listed(preview(two_runnable, *args)) == expected


def test_match_nested_relative_path(repo):
    write_lab(repo, 'week-1/gamma', lab_metadata('gamma'), script=SAFE_SCRIPT)
    assert listed(preview(repo, '--match', 'week-1/*')) == ['week-1/gamma']
    assert listed(preview(repo, '--match', 'gamma')) == ['week-1/gamma']


def test_missing_labs_directory_is_usage_error(tmp_path):
    result = preview(tmp_path)
    assert result.returncode == 2
    assert 'No labs directory under' in result.stderr


def test_run_blocks_mutating_batch_without_opt_in(repo):
    write_lab(repo, 'safe', lab_metadata('safe'), script=SAFE_SCRIPT)
    write_lab(repo, 'writer', lab_metadata('writer', execution__mutation='create-owned',
                                           execution__cleanup='script'), script=SAFE_SCRIPT)
    result = preview(repo, '--run')
    assert result.returncode == 2
    assert 'BLOCKED: non-read-only or unclassified labs: writer' in result.stderr
    assert not list(repo.rglob('ran.marker'))  # the whole batch is blocked, including 'safe'


def test_run_blocks_unclassified_mutation(repo):
    write_lab(repo, 'nometa', None, script=SAFE_SCRIPT)
    result = preview(repo, '--run')
    assert result.returncode == 2
    assert 'BLOCKED: non-read-only or unclassified labs: nometa' in result.stderr


def test_run_with_no_match_does_nothing(two_runnable):
    result = preview(two_runnable, '--match', 'nothing', '--run')
    assert result.returncode == 0
    assert 'Nothing to run.' in result.stdout


def test_run_refuses_evidence_inside_repository(two_runnable):
    result = run_tool('run-labs', '--root', two_runnable, '--run',
                      env={'COLLAB_DOWNLOAD': str(two_runnable / 'evidence')})
    assert result.returncode == 2
    assert 'BLOCKED: evidence destination must be outside repository' in result.stderr
    assert not (two_runnable / 'evidence').exists()


def test_run_executes_read_only_labs_and_writes_evidence(two_runnable, tmp_path, bash_env):
    evidence = tmp_path / 'evidence'
    result = run_tool('run-labs', '--root', two_runnable, '--match', 'alpha', '--run',
                      env={**bash_env, 'COLLAB_DOWNLOAD': str(evidence)})
    assert result.returncode == 0, result.stderr
    assert (two_runnable / 'labs/alpha/scripts/ran.marker').exists()
    assert not (two_runnable / 'labs/beta/scripts/ran.marker').exists()
    batch, = evidence.glob('lab-batch-*')
    assert (batch / 'alpha.exit.txt').read_text(encoding='utf-8') == '0\n'
    assert (batch / 'alpha.stdout.txt').read_text(encoding='utf-8') == 'fixture-ran\n'
    report = json.loads((batch / 'report.json').read_text(encoding='utf-8'))
    assert [r['lab'] for r in report['results']] == ['alpha']
    assert 'Completed: 1/1 runners returned zero.' in result.stdout


def test_run_returns_one_when_a_script_fails(repo, tmp_path, bash_env):
    write_lab(repo, 'broken', lab_metadata('broken'), script='#!/usr/bin/env bash\nexit 3\n')
    result = run_tool('run-labs', '--root', repo, '--run', env={**bash_env, 'COLLAB_DOWNLOAD': str(tmp_path / 'ev')})
    assert result.returncode == 1
    assert '  exit=3' in result.stdout


# --- Known quirks: current behavior, recorded but not endorsed ---------------------------

def test_quirk_lab_without_metadata_is_listed_as_runnable(repo):
    write_lab(repo, 'nometa', None, script=SAFE_SCRIPT)
    result = preview(repo)
    assert listed(result) == ['nometa']
    assert 'status=unknown  mutation=unknown' in result.stdout


def test_quirk_schema_invalid_metadata_is_not_rejected(repo):
    """The line parser never validates: an invalid status still selects the lab."""
    write_lab(repo, 'odd', lab_metadata('odd', status='not-a-status'), script=SAFE_SCRIPT)
    assert listed(preview(repo, '--status', 'not-a-status')) == ['odd']


def test_quirk_block_style_lists_are_invisible_to_filters(repo):
    """Valid YAML that uses block-style lists is not understood by the line parser."""
    write_lab(repo, 'block', 'schema_version: 1\nid: block\ntopics:\n  - regions\n', script=SAFE_SCRIPT)
    assert listed(preview(repo, '--tag', 'regions')) == []


def test_quirk_lab_without_run_script_is_invisible(two_runnable):
    assert 'docs-only' not in preview(two_runnable).stdout


def test_quirk_abbreviated_options_are_accepted(two_runnable):
    """argparse prefix matching: '--allow' is silently read as '--allow-mutation'."""
    result = preview(two_runnable, '--allow')
    assert result.returncode == 0
    assert 'Preview only.' in result.stdout
