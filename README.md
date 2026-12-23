# AWS Learning Lab

Independent, question-driven AWS investigations using Python-first tooling and Windows Git Bash. This is a repository scaffold, not an implemented lab runner or AWS configuration tool.

## Organization

- `labs/`: one investigation per lab, including its question, objectives, safety constraints, steps, verification, cleanup and findings.
- `bin/`: future extensionless executable entry points (`#!/usr/bin/env python3` or `#!/usr/bin/env bash`).
- `lib/python/`: future Python implementations.
- `lib/shell/`: future sourced Bash helpers.
- `schemas/`: future minimal lab metadata contracts.
- `docs/`: architecture and contracts.

Read [ROADMAP.md](ROADMAP.md) for sequencing and [CONVENTIONS.md](CONVENTIONS.md) for safety and evidence rules. The historical IAM exercise workspace is separate from this repository. No AWS credentials, raw execution evidence or local account configuration should be committed.

**Status:** Initial scaffold with a metadata schema, an offline `bin/validate-labs` validator, and a draft IAM policy-evaluation investigation. The validator does not contact AWS. No configure capability, AWS lab runner, or live execution is implemented.
