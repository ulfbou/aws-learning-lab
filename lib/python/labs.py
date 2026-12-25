"""Shared lab metadata loader.

Finds every ``lab.yaml`` under ``labs/`` (nested directories allowed), parses it,
validates it against ``schemas/lab.schema.json`` and the repository contracts in
CONVENTIONS.md, resolves lab references, and returns one record per file with
per-lab diagnostics. This is the single validity interpretation used by
bin/validate-labs and bin/labs. The loader is offline and read-only: it never runs a lab,
never contacts AWS and does not format output.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

LABS_DIR = 'labs'
DEFINITION_FILE = 'lab.yaml'
README_FILE = 'README.md'
RUN_SCRIPT = Path('scripts') / 'run.sh'
SCHEMA_FILE = Path('schemas') / 'lab.schema.json'

README_SECTIONS = ('question', 'objectives', 'prerequisites', 'account context', 'cost', 'mutation', 'run',
                   'verify', 'cleanup', 'findings')
MUTATING = {'create-owned', 'modify-owned', 'destructive-owned', 'org-admin'}


class LoaderError(Exception):
    """The loader cannot work at all, for example because the schema is unusable."""


@dataclass(frozen=True)
class LabRecord:
    """One ``lab.yaml`` file: its metadata when valid, and every problem found.

    ``data`` is the schema-valid metadata, or ``None`` when the file could not be
    read, parsed or validated. ``parsed`` is whatever YAML produced, valid or not,
    for diagnostics only. ``errors`` holds definition problems: YAML, schema,
    duplicate id and repository contracts (README sections, safety declarations).
    ``reference_errors`` holds unresolved or ambiguous lab references. A record is
    ``valid`` only when both are empty, which is exactly when bin/validate-labs
    reports nothing for it.
    """

    root: Path
    definition: Path
    data: dict[str, Any] | None
    parsed: Any
    errors: tuple[str, ...]
    reference_errors: tuple[str, ...] = ()

    @property
    def valid(self) -> bool:
        return self.data is not None and not self.errors and not self.reference_errors

    @property
    def all_errors(self) -> tuple[str, ...]:
        return self.errors + self.reference_errors

    @property
    def directory(self) -> Path:
        return self.definition.parent

    @property
    def relative_directory(self) -> str:
        return self.directory.relative_to(self.root).as_posix()

    @property
    def id(self) -> str | None:
        return self.data['id'] if self.data is not None else None

    @property
    def label(self) -> str:
        """Best available name for messages: the declared id, else the directory path."""
        return self.id or self.relative_directory

    @property
    def readme(self) -> Path:
        return self.directory / README_FILE

    @property
    def run_script(self) -> Path:
        return self.directory / RUN_SCRIPT

    @property
    def runnable(self) -> bool:
        """True when the lab is valid and ships a regular (non-symlink) scripts/run.sh."""
        script = self.run_script
        return self.valid and script.is_file() and not script.is_symlink()

    def values(self, field: str) -> tuple[str, ...]:
        """Normalized values of a dotted field such as ``execution.cost``.

        Scalars become one-item tuples. Missing fields and invalid records give an
        empty tuple, so absent metadata can never match a filter.
        """
        node: Any = self.data
        for part in field.split('.'):
            if not isinstance(node, dict) or part not in node:
                return ()
            node = node[part]
        if node is None:
            return ()
        if isinstance(node, list):
            return tuple(str(item) for item in node)
        return (str(node),)


def load_schema(root: Path) -> dict[str, Any]:
    path = Path(root) / SCHEMA_FILE
    try:
        schema = json.loads(path.read_text(encoding='utf-8'))
        Draft202012Validator.check_schema(schema)
    except (OSError, ValueError) as exc:
        raise LoaderError(f'cannot load schema {path}: {exc}') from exc
    except SchemaError as exc:
        location = '.'.join(map(str, exc.path)) or 'root'
        raise LoaderError(f'cannot load schema {path}: invalid JSON Schema: {exc.message} (at {location})') from exc
    return schema


def find_definitions(root: Path) -> list[Path]:
    """All non-symlink ``lab.yaml`` files under ``labs/``, in deterministic order."""
    labs_dir = Path(root) / LABS_DIR
    if not labs_dir.is_dir():
        return []
    found = (p for p in labs_dir.rglob(DEFINITION_FILE) if p.is_file() and not p.is_symlink())
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def discover(root: Path) -> list[LabRecord]:
    """Load and validate every lab definition under ``root``.

    Labs whose id is declared more than once are all marked invalid, and such an
    id cannot satisfy a reference, because it does not identify a single lab.
    """
    root = Path(root).resolve()
    validator = Draft202012Validator(load_schema(root), format_checker=FormatChecker())
    loaded = [(path, *_read_definition(path, validator)) for path in find_definitions(root)]

    definitions_by_id: dict[str, list[Path]] = defaultdict(list)
    for path, data, _, _ in loaded:
        if data is not None:
            definitions_by_id[data['id']].append(path)

    records = []
    for path, data, parsed, errors in loaded:
        if data is not None:
            for other in definitions_by_id[data['id']]:
                if other != path:
                    errors.append(f"duplicate id '{data['id']}' also defined in {other.relative_to(root).as_posix()}")
            errors.extend(_contract_errors(path.parent, data))
        records.append(LabRecord(root, path, data, parsed, tuple(errors),
                                 tuple(_reference_errors(parsed, definitions_by_id))))
    return records


def _contract_errors(directory: Path, data: dict[str, Any]) -> list[str]:
    """Repository rules beyond the schema, for one schema-valid lab."""
    errors = []
    if directory.name != data['id']:
        errors.append(f'duplicate id or directory name mismatch: {data["id"]}')
    readme = directory / README_FILE
    if not readme.is_file():
        return errors + ['missing README.md']
    text = readme.read_text(encoding='utf-8').lower()
    for section in README_SECTIONS:
        if f'## {section}' not in text:
            errors.append(f'README missing heading ## {section.title()}')
    execution = data['execution']
    if execution['mutation'] in MUTATING:
        if execution['cleanup'] == 'none':
            errors.append('mutating lab cannot declare cleanup none')
        if 'cleanup verification' not in text:
            errors.append('mutating lab must document cleanup verification')
    elif execution['cleanup'] != 'none':
        errors.append('non-mutating lab should declare cleanup none')
    if execution['mutation'] == 'org-admin' and execution['account_context'] != 'organization-management':
        errors.append('org-admin requires organization-management account context')
    page = data['artifacts']['page']
    if page:
        candidate = (directory / page).resolve()
        if not candidate.is_relative_to(directory.resolve()) or not candidate.is_file():
            errors.append('declared page must exist inside lab')
    if data['status'] in ('verified', 'published') and not data.get('verified'):
        errors.append('verified/published status requires evidence provenance')
    return errors


def _reference_errors(parsed: Any, definitions_by_id: dict[str, list[Path]]) -> list[str]:
    """Learning prerequisites and runtime dependencies that do not name exactly one lab.

    Targets are schema-valid lab ids. References are read from the parsed YAML, so a
    lab that fails the schema still has its references reported.
    """
    if not isinstance(parsed, dict) or not isinstance(parsed.get('learning'), dict) \
            or not isinstance(parsed.get('dependencies'), dict):
        return []
    errors = []
    for ref in parsed['learning'].get('prerequisites', []) + parsed['dependencies'].get('runtime', []):
        count = len(definitions_by_id.get(ref, ()))
        if count == 0:
            errors.append(f'unresolved lab reference: {ref}')
        elif count > 1:
            errors.append(f'ambiguous lab reference: {ref} (id is declared {count} times)')
    return errors


def _read_definition(path: Path, validator: Draft202012Validator) -> tuple[dict[str, Any] | None, Any, list[str]]:
    """Parse and schema-validate one file. Returns ``(valid data or None, parsed YAML, errors)``."""
    try:
        parsed = yaml.safe_load(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return None, None, [f'YAML error: {exc}']
    issues = sorted(validator.iter_errors(parsed), key=lambda e: str(e.path))
    if issues:
        return None, parsed, [f'{".".join(map(str, e.path)) or "root"}: {e.message}' for e in issues]
    return parsed, parsed, []
