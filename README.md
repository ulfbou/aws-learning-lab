# AWS Learning Lab

Independent, question-driven AWS investigations using Python-first tooling and Windows Git Bash. This is a repository scaffold, not an implemented lab runner or AWS configuration tool.

## Organization

- `labs/`: one investigation per lab, including its question, objectives, safety constraints, steps, verification, cleanup and findings.
- `bin/`: extensionless executable entry points (`#!/usr/bin/env python3` or `#!/usr/bin/env bash`).
- `lib/python/`: Python implementations, including the shared lab metadata loader (`labs.py`).
- `lib/shell/`: future sourced Bash helpers.
- `schemas/`: future minimal lab metadata contracts.
- `docs/`: architecture and contracts.
- `tests/`: offline pytest suite for the `bin/` tools (`python -m pytest tests`).

## Tools

All three run from Git Bash or PowerShell. Discovery and validation are offline.

- `bin/labs list [filters]` and `bin/labs show <id>`: discover every valid lab, runnable or not. They never run scripts or call AWS.
- `bin/labs learn list [--json]` and `bin/labs learn start iam-boundary --offline`: explore the curated offline investigation. Use `learn resume`, `status [--json]`, `report`, or `reset` with a session ID; `cleanup` is unavailable. Interactive `help` lists controls. A changed scenario cannot be resumed or reported against an older session.
- `bin/validate-labs`: check `labs/**/lab.yaml` against the schema and the README and safety contracts.
- `bin/run-labs`: preview, and with an explicit `--run`, execute labs that ship `scripts/run.sh`. It uses its own metadata parser, which can differ from `bin/labs` for unusual YAML.

`learn` exits 0 on success and 2 for invalid usage, invalid scenarios, session errors, or unavailable cleanup. Its IAM results are local fixture-derived evidence, not AWS observations or proof of authorization.

Read [ROADMAP.md](ROADMAP.md) for sequencing and [CONVENTIONS.md](CONVENTIONS.md) for safety and evidence rules. The historical IAM exercise workspace is separate from this repository. Project reports live in `$(git rev-parse --show-toplevel)/.dx/labs/reports/`; runtime evidence and learner sessions remain outside tracked repository content under `$COLLAB_DOWNLOAD/labs/` or `../.dx/labs/` beside the repository. Raw evidence and session artifacts must not be committed. No AWS credentials, raw execution evidence or local account configuration should be committed.

**Status:** Scaffold with a metadata schema, an offline validator, offline discovery (`bin/labs`), a batch runner for scripted labs (`bin/run-labs`), and draft investigations. No configure capability is implemented.
