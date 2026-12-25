"""Increment 0b/3: target behavior of the bin/labs discovery CLI (list, show)."""
from __future__ import annotations

import pytest

from conftest import REPO_ROOT, SAFE_SCRIPT, lab_metadata, readme_text, run_tool, write_lab


def labs_cmd(*args, root=None):
    prefix = ['--root', root] if root is not None else []
    return run_tool('labs', *prefix, *args)


def listed_ids(result) -> list[str]:
    """Lab ids from the compact table: the rows between the header and the first blank line."""
    lines = result.stdout.splitlines()
    assert lines[0].startswith('ID ')
    rows = lines[1:lines.index('')]
    return [row.split()[0] for row in rows]


@pytest.fixture
def catalog(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', topics=['regions', 'zones'], services=['ec2']), script=SAFE_SCRIPT)
    write_lab(repo, 'beta', lab_metadata('beta', topics=['regions'], services=['iam', 's3'], status='runnable',
                                         execution__account_context='organization-member',
                                         execution__cost='negligible-expected',
                                         learning__domains=['secure-architectures']))
    write_lab(repo, 'group/gamma', lab_metadata('gamma', topics=['vpc'], execution__mutation='create-owned',
                                                execution__cleanup='script'), script=SAFE_SCRIPT,
              readme=readme_text(extra='Cleanup verification: documented\n'))
    return repo


def test_list_real_repository_includes_non_runnable_lab():
    result = labs_cmd('list')
    assert result.returncode == 0, result.stderr
    assert listed_ids(result) == ['iam-evaluation-layers', 'iam-policy-evaluation', 'network-decision-scenario',
                                  'regional-service-availability', 'regions-and-azs-inventory',
                                  'route53-resolution-and-routing', 'vpc-cidr-subnet-design',
                                  'vpc-endpoint-private-access', 'vpc-traffic-path-evaluation']
    iam_line = next(l for l in result.stdout.splitlines() if l.startswith('iam-policy-evaluation '))
    assert ' no ' in iam_line


def test_list_output_is_deterministic_ascii(catalog):
    first, second = labs_cmd('list', root=catalog), labs_cmd('list', root=catalog)
    assert first.stdout == second.stdout
    assert first.stdout.isascii()
    assert first.stdout.splitlines()[0].split() == ['ID', 'STATUS', 'RUN', 'MUTATION', 'COST', 'TITLE']
    assert listed_ids(first) == ['alpha', 'beta', 'gamma']
    assert '3 lab(s) listed, 2 runnable. Discovery only: nothing was executed.' in first.stdout


@pytest.mark.parametrize('args, expected', [
    (['--tag', 'regions'], ['alpha', 'beta']),
    (['--tag', 'regions', '--tag', 'zones'], ['alpha']),          # repeated = AND, as in run-labs
    (['--tag', 'region'], []),                                    # exact match only
    (['--service', 'iam'], ['beta']),
    (['--domain', 'secure-architectures'], ['beta']),
    (['--domain', 'global-infrastructure'], ['alpha', 'gamma']),
    (['--status', 'runnable'], ['beta']),
    (['--cost', 'negligible-expected'], ['beta']),
    (['--mutation', 'read-only'], ['alpha', 'beta']),
    (['--account-context', 'organization-member'], ['beta']),
    (['--runnable'], ['alpha', 'gamma']),
    (['--runnable', '--mutation', 'read-only'], ['alpha']),     # different filters = AND
    (['--match', 'group/*'], ['gamma']),
    (['--match', 'b*'], ['beta']),
])
def test_list_filters(catalog, args, expected):
    result = labs_cmd('list', *args, root=catalog)
    assert result.returncode == 0, result.stderr
    if expected:
        assert listed_ids(result) == expected
    else:
        assert 'No labs match the given filters.' in result.stdout


def test_unknown_enum_value_is_rejected_with_choices(catalog):
    result = labs_cmd('list', '--cost', 'free', root=catalog)
    assert result.returncode == 2
    assert "invalid choice: 'free'" in result.stderr and 'zero-expected' in result.stderr


def test_invalid_lab_is_excluded_and_reported(catalog):
    write_lab(catalog, 'broken', lab_metadata('broken', status='bogus'), script=SAFE_SCRIPT)
    result = labs_cmd('list', root=catalog)
    assert result.returncode == 1
    assert listed_ids(result) == ['alpha', 'beta', 'gamma']        # invalid labs never match
    assert 'labs/broken/lab.yaml: status:' in result.stderr
    assert 'bin/validate-labs' in result.stderr


def test_duplicate_ids_are_reported_not_listed(repo):
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    result = labs_cmd('list', root=repo)
    assert result.returncode == 1
    assert "duplicate id 'same'" in result.stderr
    assert 'No labs match' in result.stdout


def test_show_non_runnable_lab():
    result = labs_cmd('show', 'iam-policy-evaluation')
    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert 'id:               iam-policy-evaluation' in out
    assert 'readme:           labs/iam-policy-evaluation/README.md' in out
    assert 'runnable:         no (no scripts/run.sh)' in out
    assert 'mutation:         read-only' in out
    assert 'account context:  personal' in out
    assert 'does not authorize execution' in out


def test_show_runnable_lab_points_to_run_labs(catalog):
    out = labs_cmd('show', 'gamma', root=catalog).stdout
    assert 'location:         labs/group/gamma' in out
    assert 'runnable:         yes (scripts/run.sh)' in out
    assert 'bin/run-labs --match group/gamma' in out


def test_show_unknown_id(catalog):
    result = labs_cmd('show', 'nope', root=catalog)
    assert result.returncode == 1
    assert "unknown lab id 'nope'" in result.stderr


def test_show_duplicate_id_refuses_to_choose(repo):
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    result = labs_cmd('show', 'same', root=repo)
    assert result.returncode == 1
    assert 'labs/one/same/lab.yaml' in result.stderr and 'labs/two/same/lab.yaml' in result.stderr


def test_discovery_never_executes_scripts(catalog):
    labs_cmd('list', root=catalog)
    labs_cmd('list', '--runnable', root=catalog)
    labs_cmd('show', 'gamma', root=catalog)
    assert not list(catalog.rglob('ran.marker'))


@pytest.mark.parametrize('option', ['--run', '--allow-mutation'])
def test_execution_options_are_rejected(option):
    """No prefix matching: '--run' must not be read as an abbreviation of '--runnable'."""
    result = labs_cmd('list', option)
    assert result.returncode == 2
    assert f'unrecognized arguments: {option}' in result.stderr


def test_help_states_offline_and_no_execution():
    out = labs_cmd('--help').stdout
    assert 'offline' in out.lower() and 'never runs' in out.lower()


def test_default_root_is_the_repository_holding_bin_labs(tmp_path):
    result = run_tool('labs', 'list', cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert 'iam-policy-evaluation' in result.stdout


# --- Discovery and validation agree on validity (M1 correction 1) ------------------------

REJECTED_BY_REPOSITORY_CONTRACTS = {
    'missing-section': dict(readme=readme_text(('Question',))),
    'no-cleanup-verification': dict(metadata=dict(execution__mutation='create-owned', execution__cleanup='script')),
    'cleanup-mismatch': dict(metadata=dict(execution__cleanup='manual')),
    'missing-page': dict(metadata=dict(artifacts__page='missing.html')),
    'unproven-verified': dict(metadata=dict(status='verified')),
    'dangling-reference': dict(metadata=dict(learning__prerequisites=['ghost'])),
}


@pytest.mark.parametrize('case', sorted(REJECTED_BY_REPOSITORY_CONTRACTS))
def test_lab_rejected_by_validator_is_not_discoverable(repo, case):
    spec = REJECTED_BY_REPOSITORY_CONTRACTS[case]
    write_lab(repo, 'fine', lab_metadata('fine'))
    write_lab(repo, case, lab_metadata(case, **spec.get('metadata', {})), readme=spec.get('readme'))

    validation = run_tool('validate-labs', '--root', repo)
    assert validation.returncode == 1 and f'{case}' in validation.stderr

    listing = labs_cmd('list', root=repo)
    assert listing.returncode == 1
    assert listed_ids(listing) == ['fine']
    assert f'INVALID: labs/{case}/lab.yaml:' in listing.stderr

    shown = labs_cmd('show', case, root=repo)
    assert shown.returncode == 1
    assert f"lab id '{case}' cannot be shown because its definition is invalid" in shown.stderr


def test_show_is_unaffected_by_unrelated_invalid_lab(catalog):
    write_lab(catalog, 'broken', lab_metadata('broken'), readme=readme_text(('Question',)))
    result = labs_cmd('show', 'alpha', root=catalog)
    assert result.returncode == 0
    assert 'id:               alpha' in result.stdout
