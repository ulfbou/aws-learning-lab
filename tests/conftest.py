"""Shared fixtures: throwaway lab repositories and helpers to run the bin/ tools."""
from __future__ import annotations

import copy
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN = REPO_ROOT / 'bin'
LIB_PYTHON = REPO_ROOT / 'lib' / 'python'

README_SECTIONS = ('Question', 'Objectives', 'Prerequisites', 'Account context', 'Cost',
                   'Mutation', 'Run', 'Verify', 'Cleanup', 'Findings')

BASE_METADATA = {
    'schema_version': 1,
    'id': 'example',
    'title': 'Example lab',
    'status': 'draft',
    'type': 'lab',
    'services': ['ec2'],
    'topics': ['regions'],
    'execution': {'account_context': 'personal', 'mutation': 'read-only',
                  'cost': 'zero-expected', 'cleanup': 'none'},
    'learning': {'domains': ['global-infrastructure'], 'prerequisites': []},
    'dependencies': {'runtime': [], 'produces': [], 'consumes': []},
    'artifacts': {'page': None, 'publish_path': None},
}

# Executes only inside a fixture repository; touches nothing but its own marker.
SAFE_SCRIPT = '#!/usr/bin/env bash\necho fixture-ran\ntouch "$(dirname "$0")/ran.marker"\n'


def lab_metadata(lab_id: str, **overrides) -> dict:
    """Valid metadata for ``lab_id``. Double underscores reach nested keys: ``execution__cost='billable'``."""
    data = copy.deepcopy(BASE_METADATA)
    data['id'] = lab_id
    data['title'] = lab_id.replace('-', ' ').capitalize()
    for key, value in overrides.items():
        target = data
        *parents, leaf = key.split('__')
        for part in parents:
            target = target[part]
        target[leaf] = value
    return data


def to_lab_yaml(data: dict, indent: str = '') -> str:
    """Serialize in the style of the real labs: block mappings, inline lists.

    bin/run-labs' line parser only understands that style, so fixtures use it too.
    """
    lines = []
    for key, value in data.items():
        if isinstance(value, dict):
            lines.append(f'{indent}{key}:\n' + to_lab_yaml(value, indent + '  '))
        else:
            # Dumping inside a one-item flow list yields '[value]'; strip the brackets.
            inline = yaml.safe_dump([value], default_flow_style=True, width=1000).strip()[1:-1]
            lines.append(f'{indent}{key}: {inline}\n')
    return ''.join(lines)


def readme_text(sections=README_SECTIONS, extra: str = '') -> str:
    return '# Lab\n\n' + ''.join(f'## {name}\n\ntext\n\n' for name in sections) + extra


def write_lab(repo: Path, relative: str, metadata: dict | str | None, *, script: str | None = None,
              readme: str | None = None) -> Path:
    """Create ``repo/labs/<relative>``. ``metadata`` may be a dict, raw YAML text or None (no file)."""
    directory = repo / 'labs' / relative
    directory.mkdir(parents=True, exist_ok=True)
    if isinstance(metadata, dict):
        (directory / 'lab.yaml').write_text(to_lab_yaml(metadata), encoding='utf-8')
    elif isinstance(metadata, str):
        (directory / 'lab.yaml').write_text(metadata, encoding='utf-8')
    (directory / 'README.md').write_text(readme if readme is not None else readme_text(), encoding='utf-8')
    if script is not None:
        (directory / 'scripts').mkdir(exist_ok=True)
        (directory / 'scripts' / 'run.sh').write_text(script, encoding='utf-8', newline='\n')
    return directory


@pytest.fixture
def repo(tmp_path) -> Path:
    """An empty lab repository that holds the real schema, so tools run with ``--root``."""
    root = tmp_path / 'repo'
    (root / 'schemas').mkdir(parents=True)
    shutil.copy(REPO_ROOT / 'schemas' / 'lab.schema.json', root / 'schemas' / 'lab.schema.json')
    (root / 'labs').mkdir()
    return root


def run_tool(name: str, *args, cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    full_env = {**os.environ, **(env or {})}
    return subprocess.run([sys.executable, str(BIN / name), *map(str, args)], cwd=cwd, env=full_env,
                          capture_output=True, text=True, encoding='utf-8', check=False)


@pytest.fixture(scope='session')
def bash_env() -> dict:
    """Skip unless a bare ``bash`` works the way bin/run-labs invokes it.

    bin/run-labs calls ``subprocess.run(['bash', script])``. On Windows that name is
    resolved by CreateProcess, which searches System32 before PATH, so it can hit
    the WSL launcher instead of Git Bash. Probing the same call keeps these tests
    honest about what run-labs would really execute.
    """
    try:
        probe = subprocess.run(['bash', '-c', 'echo ok'], capture_output=True, text=True, timeout=30)
        works = probe.returncode == 0 and probe.stdout.strip() == 'ok'
    except (OSError, subprocess.SubprocessError):
        works = False
    if not works:
        pytest.skip("'bash' as resolved by bin/run-labs does not run scripts on this host")
    return {}
