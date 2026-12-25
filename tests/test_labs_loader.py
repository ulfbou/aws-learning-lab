"""Increment 0b/1: target behavior of the shared loader in lib/python/labs.py."""
from __future__ import annotations

import socket
import subprocess
import sys

import pytest

from conftest import LIB_PYTHON, REPO_ROOT, SAFE_SCRIPT, lab_metadata, write_lab

sys.path.insert(0, str(LIB_PYTHON))
import labs  # noqa: E402


def by_label(records):
    return {r.label: r for r in records}


def test_discovers_real_labs_including_non_runnable():
    records = by_label(labs.discover(REPO_ROOT))
    assert set(records) == {'iam-policy-evaluation', 'regional-service-availability', 'regions-and-azs-inventory',
                           'vpc-traffic-path-evaluation', 'iam-evaluation-layers', 'vpc-cidr-subnet-design',
                           'vpc-endpoint-private-access', 'route53-resolution-and-routing',
                           'network-decision-scenario'}
    assert all(r.valid for r in records.values())
    assert not records['iam-policy-evaluation'].runnable
    assert records['regions-and-azs-inventory'].runnable


def test_nested_labs_are_discovered(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha'))
    write_lab(repo, 'group/beta', lab_metadata('beta'), script=SAFE_SCRIPT)
    records = by_label(labs.discover(repo))
    assert records['beta'].relative_directory == 'labs/group/beta'
    assert records['beta'].runnable


def test_order_is_deterministic(repo):
    for name in ('zeta', 'alpha', 'group/mid'):
        write_lab(repo, name, lab_metadata(name.rsplit('/', 1)[-1]))
    assert [r.relative_directory for r in labs.discover(repo)] == ['labs/alpha', 'labs/group/mid', 'labs/zeta']


def test_duplicate_ids_invalidate_every_copy(repo):
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    records = labs.discover(repo)
    assert len(records) == 2
    assert not any(r.valid for r in records)
    assert "duplicate id 'same' also defined in labs/two/same/lab.yaml" in records[0].errors


def test_yaml_error_is_reported_per_lab(repo):
    write_lab(repo, 'good', lab_metadata('good'))
    write_lab(repo, 'bad', 'id: [unclosed\n')
    records = {r.relative_directory: r for r in labs.discover(repo)}
    assert records['labs/good'].valid
    bad = records['labs/bad']
    assert bad.data is None and bad.errors[0].startswith('YAML error:')
    assert bad.label == 'labs/bad'


def test_schema_invalid_metadata_fails_closed(repo):
    write_lab(repo, 'odd', lab_metadata('odd', execution__mutation='whatever'), script=SAFE_SCRIPT)
    (record,) = labs.discover(repo)
    assert not record.valid and record.data is None
    assert not record.runnable              # a script alone never makes an invalid lab runnable
    assert record.values('execution.mutation') == ()
    assert any(e.startswith('execution.mutation:') for e in record.errors)


def test_values_normalizes_scalars_lists_and_missing(repo):
    write_lab(repo, 'alpha', lab_metadata('alpha', services=['ec2', 'sts']))
    (record,) = labs.discover(repo)
    assert record.values('services') == ('ec2', 'sts')
    assert record.values('execution.cost') == ('zero-expected',)
    assert record.values('artifacts.page') == ()
    assert record.values('verified') == ()
    assert record.values('no.such.field') == ()


def test_symlinked_run_script_is_not_runnable(repo, tmp_path):
    directory = write_lab(repo, 'alpha', lab_metadata('alpha'))
    target = tmp_path / 'elsewhere.sh'
    target.write_text(SAFE_SCRIPT, encoding='utf-8')
    (directory / 'scripts').mkdir()
    try:
        (directory / 'scripts' / 'run.sh').symlink_to(target)
    except OSError:
        pytest.skip('creating symlinks is not permitted on this host')
    (record,) = labs.discover(repo)
    assert not record.runnable


def test_missing_labs_directory_gives_no_records(tmp_path):
    (tmp_path / 'schemas').mkdir()
    (tmp_path / 'schemas' / 'lab.schema.json').write_text((REPO_ROOT / 'schemas/lab.schema.json').read_text())
    assert labs.discover(tmp_path) == []


def test_unusable_schema_raises_loader_error(tmp_path):
    with pytest.raises(labs.LoaderError, match='cannot load schema'):
        labs.discover(tmp_path)


def test_loader_is_offline_and_never_executes(repo, monkeypatch):
    write_lab(repo, 'alpha', lab_metadata('alpha'), script=SAFE_SCRIPT)

    def forbidden(*args, **kwargs):
        raise AssertionError('loader must not open sockets or start processes')

    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    assert labs.discover(repo)[0].runnable
    assert not list(repo.rglob('ran.marker'))



def test_malformed_schema_raises_loader_error(tmp_path):
    """M1 correction 3: jsonschema's SchemaError becomes an actionable LoaderError."""
    (tmp_path / 'schemas').mkdir()
    (tmp_path / 'schemas' / 'lab.schema.json').write_text('{"type": 12}', encoding='utf-8')
    with pytest.raises(labs.LoaderError, match=r"cannot load schema .*lab\.schema\.json: invalid JSON Schema: "
                                               r"12 is not valid under any of the given schemas"):
        labs.discover(tmp_path)


def test_contract_violation_makes_record_invalid(repo):
    """M1 correction 1: repository contracts, not only the schema, decide validity."""
    write_lab(repo, 'alpha', lab_metadata('alpha', execution__cleanup='manual'))
    (record,) = labs.discover(repo)
    assert record.data is not None and not record.valid
    assert record.errors == ('non-mutating lab should declare cleanup none',)


def test_reference_to_duplicate_id_is_ambiguous(repo):
    write_lab(repo, 'one/same', lab_metadata('same'))
    write_lab(repo, 'two/same', lab_metadata('same'))
    write_lab(repo, 'alpha', lab_metadata('alpha', learning__prerequisites=['same']))
    alpha = next(r for r in labs.discover(repo) if r.id == 'alpha')
    assert not alpha.valid
    assert alpha.reference_errors == ('ambiguous lab reference: same (id is declared 2 times)',)
