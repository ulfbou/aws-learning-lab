# AWS Learning Lab conventions (v1)

## Purpose and ownership
An investigation is the canonical unit: `labs/<stable-slug>/`. Grouping directories are permitted (`labs/<group>/<stable-slug>/`); the lab directory name equals its `id`, ids are unique across all of `labs/`, and references use ids, never paths. It may cross AWS services. Lab definitions are versioned in Git; executions are distinct events; findings are promoted to the lab's README; presentations explain findings without duplicating operating instructions. Learning order is metadata, not a directory hierarchy.

## Required lab files
Each lab has `README.md` and `lab.yaml` conforming to `schemas/lab.schema.json`. `README.md` is the **only canonical operational document**: question, objectives, prerequisites, account context, cost, mutation, run, verify, cleanup and findings. Exercises and interactive pages link to it for operational instructions. Add subdirectories only when used.

## Metadata and consumers
- `id`, `title`, `type`, `status`: validator and human discovery.
- `services`, `topics`, `learning.domains`, `learning.prerequisites`: discovery and future learning paths; no index generator is required initially.
- `execution.account_context`, `execution.mutation`, `execution.cost`, `execution.cleanup`: validator, operator and future guard.
- `dependencies.runtime`, `produces`, `consumes`: runtime ordering, ownership and teardown planning; never conflate with learning prerequisites.
- `artifacts.page`: presentation discovery; `publish_path` is optional and does not authorize publication.
- `verified`: optional evidence provenance, not an assertion that every step passed.

## Safety vocabulary
Mutation classes: `none` (offline only), `read-only` (AWS reads), `create-owned`, `modify-owned`, `destructive-owned`, `org-admin`. Classes describe the **maximum permitted operations** for a lab, not AWS IAM permissions. Cost: `zero-expected`, `negligible-expected`, `billable`. Cleanup: `none`, `script`, `manual`.

A mutating lab MUST document cleanup and verification of cleanup in its README. `org-admin` requires explicit organizational scope and authorization. The validator checks declarations and documentation; it cannot prove AWS costs, ownership or authorization. A sourced guard protects only scripts that call it; direct AWS CLI commands require explicit account checks and ownership verification before mutation. Do not treat an environment variable as sufficient authorization.

Keep real account IDs, profile allowlists, credentials and account-specific configuration outside Git. Example configuration may use placeholders. Use AWS CLI named profiles and temporary credentials; never embed access keys. Prefer no-cost simulations when they meet the objective. Use `ref` tagging when supported, configurable by each operator, and verify actual tags.

## Execution evidence
Raw stdout, stderr, inventories and account-specific reports remain outside Git in the explicitly chosen exercise workspace. Record a sanitized manifest entry for evidence supporting a finding: lab id, definition commit, UTC execution date, account context type, region, AWS CLI version, outcome, evidence SHA-256 and an opaque external evidence identifier. No account ID, principal ARN, credentials or absolute local path in a committed manifest. Evidence hashes refer to the exact retained bytes. Raw evidence must remain retrievable through its external identifier; a hash alone is insufficient.

Reference evidence committed to Git must be sanitized and clearly distinguished from actual AWS execution evidence. Simulated IAM decisions are not proof of real resource access. Expected, observed and concluded results must be separately labeled. Avoid claiming zero charges without account-specific evidence.

## Stateful stages
Only create `stages/` when stages depend on retained state. Each stage's canonical operational section must specify setup, verification, cleanup, idempotency, partial-failure resume, state location outside Git, and ownership checks before deletion. Cleanup order follows runtime/resource dependencies, not learning order.

## Validation and evolution
Run `bin/validate-labs` from the repository root. The v1 validator enforces structural metadata, unique ids, local dependency references, basic file presence and required README sections. It does not contact AWS or execute labs. `bin/validate-labs` and `bin/labs` share one metadata interpretation (`lib/python/labs.py`); a definition that fails it is never offered by discovery. `bin/run-labs` still uses its own parser until a separately accepted migration. Add schema fields only when they have an identified consumer. Defer indexes, publishers and shared abstractions until repeated use warrants them.
