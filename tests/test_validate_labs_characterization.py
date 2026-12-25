"""Increment 0a: characterize bin/validate-labs as it behaved before M1.

Messages, streams and exit codes are pinned so the migration to the shared loader
can be checked. Tests marked ``CHANGED IN M1`` were updated deliberately when an
authorized change (nested discovery, unique ids) replaced old behavior; the
docstring records the original behavior.
"""
from __future__ import annotations

from conftest import REPO_ROOT, lab_metadata, readme_text, run_tool, write_lab


def validate(repo):
    return run_tool('validate-labs', '--root', repo)


def failures(result) -> list[str]:
    return [line for line in result.stderr.splitlines() if line.startswith('FAIL: ')]


def test_real_repository_is_valid():
    result = validate(REPO_ROOT)
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'Validated 9 lab(s): 0 error(s)\n'
    assert result.stderr == ''


def test_valid_fixture_lab(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha'))
    result = validate(repo)
    assert (result.returncode, result.stdout) == (0, 'Validated 1 lab(s): 0 error(s)\n')


def test_no_labs_is_an_error(repo):
    result = validate(repo)
    assert result.returncode == 1
    assert failures(result) and 'No lab.yaml files found under labs/' in failures(result)[0]
    assert result.stdout == 'Validated 0 lab(s): 1 error(s)\n'


def test_yaml_error(repo):
    write_lab(repo, 'bad', 'id: [unclosed\n')
    result = validate(repo)
    assert result.returncode == 1
    assert 'YAML error:' in failures(result)[0]


def test_schema_error_names_field_path(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', execution__cost='free'))
    (line,) = failures(validate(repo))
    assert line.endswith("lab.yaml: execution.cost: 'free' is not one of "
                         "['zero-expected', 'negligible-expected', 'billable']")


def test_directory_name_must_match_id(repo):
    write_lab(repo, 'folder', lab_metadata('other'))
    (line,) = failures(validate(repo))
    assert line.endswith('duplicate id or directory name mismatch: other')


def test_missing_readme(repo):
    directory = write_lab(repo, 'alpha', lab_metadata('alpha'))
    (directory / 'README.md').unlink()
    (line,) = failures(validate(repo))
    assert line.endswith('missing README.md')


def test_missing_readme_section(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha'),
              readme=readme_text(('Question', 'Objectives', 'Prerequisites', 'Account context', 'Cost',
                                  'Mutation', 'Run', 'Verify', 'Cleanup')))
    (line,) = failures(validate(repo))
    assert line.endswith('README missing heading ## Findings')


def test_mutating_lab_rules(repo):
    write_lab(repo, 'writer', lab_metadata('writer', execution__mutation='create-owned'))
    lines = failures(validate(repo))
    assert any(l.endswith('mutating lab cannot declare cleanup none') for l in lines)
    assert any(l.endswith('mutating lab must document cleanup verification') for l in lines)


def test_non_mutating_lab_must_declare_cleanup_none(repo):
    write_lab(repo, 'reader', lab_metadata('reader', execution__cleanup='manual'))
    (line,) = failures(validate(repo))
    assert line.endswith('non-mutating lab should declare cleanup none')


def test_org_admin_requires_management_context(repo):
    write_lab(repo, 'admin', lab_metadata('admin', execution__mutation='org-admin', execution__cleanup='manual'),
              readme=readme_text(extra='Cleanup verification: done\n'))
    (line,) = failures(validate(repo))
    assert line.endswith('org-admin requires organization-management account context')


def test_declared_page_must_exist_inside_lab(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', artifacts__page='../outside.html'))
    (line,) = failures(validate(repo))
    assert line.endswith('declared page must exist inside lab')


def test_verified_status_requires_provenance(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', status='verified'))
    (line,) = failures(validate(repo))
    assert line.endswith('verified/published status requires evidence provenance')


def test_unresolved_prerequisite(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', learning__prerequisites=['missing-lab']))
    (line,) = failures(validate(repo))
    assert line.endswith('unresolved lab reference: missing-lab')


def test_resolved_references(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha'))
    write_lab(repo, 'beta', lab_metadata('beta', learning__prerequisites=['alpha'], dependencies__runtime=['alpha']))
    assert validate(repo).returncode == 0


def test_errors_go_to_stderr_summary_to_stdout(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', execution__cleanup='manual'))
    result = validate(repo)
    assert result.stdout == 'Validated 1 lab(s): 1 error(s)\n'
    assert all(line.startswith('FAIL: ') for line in result.stderr.splitlines())


# --- Known quirks: current behavior, recorded but not endorsed ---------------------------

def test_quirk_reference_to_schema_invalid_lab_is_unresolved(repo):
    """Only schema-valid ids count as known, so one bad lab also breaks references to it."""
    write_lab(repo, 'alpha', lab_metadata('alpha', status='bogus'))
    write_lab(repo, 'beta', lab_metadata('beta', learning__prerequisites=['alpha']))
    lines = failures(validate(repo))
    assert any(l.endswith('unresolved lab reference: alpha') for l in lines)


def test_quirk_references_checked_even_for_schema_invalid_lab(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', status='bogus', learning__prerequisites=['ghost']))
    lines = failures(validate(repo))
    assert any(l.endswith('unresolved lab reference: ghost') for l in lines)


def test_nested_lab_is_validated(repo):
    """CHANGED IN M1 (authorized: nested discovery). Before M1 only labs/*/lab.yaml
    was read, so this nested lab was silently skipped and validation passed."""
    write_lab(repo, 'alpha', lab_metadata('alpha'))
    write_lab(repo, 'group/beta', lab_metadata('beta', execution__cost='free'))
    result = validate(repo)
    assert (result.returncode, result.stdout) == (1, 'Validated 2 lab(s): 1 error(s)\n')
    assert "execution.cost: 'free' is not one of" in result.stderr


def test_duplicate_id_across_nested_directories(repo):
    """New in M1: with nesting, two directories can share a name, so ids are checked for uniqueness."""
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    lines = failures(validate(repo))
    assert len(lines) == 2
    assert "duplicate id 'same' also defined in labs/two/same/lab.yaml" in lines[0]
    assert "duplicate id 'same' also defined in labs/one/same/lab.yaml" in lines[1]



def test_duplicate_id_does_not_satisfy_references(repo):
    """M1 correction 2: an id declared twice is ambiguous and cannot resolve a reference."""
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    write_lab(repo, 'alpha', lab_metadata('alpha', learning__prerequisites=['same'], dependencies__runtime=['same']))
    alpha_lines = [l for l in failures(validate(repo)) if 'alpha' in l]
    assert len(alpha_lines) == 2
    assert all(l.endswith('ambiguous lab reference: same (id is declared 2 times)') for l in alpha_lines)


def test_malformed_schema_is_reported_not_raised(repo):
    """M1 correction 3: an invalid JSON Schema gives FAIL and exit 1, not a traceback."""
    (repo / 'schemas' / 'lab.schema.json').write_text('{"type": 12}', encoding='utf-8')
    write_lab(repo, 'alpha', lab_metadata('alpha'))
    result = validate(repo)
    assert result.returncode == 1
    assert 'Traceback' not in result.stderr
    assert 'FAIL: cannot load schema' in result.stderr and 'invalid JSON Schema' in result.stderr
