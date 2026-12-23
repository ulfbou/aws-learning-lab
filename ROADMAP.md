# AWS Learning Lab roadmap

Status: proposed implementation sequence, 23 December 2026. **The repository architecture and independent-lab model govern this roadmap.** Configure-first is a subsequent implementation approach, not the purpose of the scaffold.

## Established architecture

- Independent investigations, one question per lab, rather than a fixed curriculum.
- Python-first: extensionless user commands in `bin/`, implementations in `lib/python/`, sourced Bash helpers in `lib/shell/` where needed.
- Minimal lab metadata, eventually validated by an executable validator, without a premature framework.
- Separate local configuration and raw stdout/stderr/evidence from tracked repository content.
- Windows Git Bash and AWS CLI compatibility; explicit account/region context and honest distinction between simulation and live behavior.
- Zero-cost lab design requires an operation-specific cost check; no blanket AWS cost guarantee.
- `ref=uffe` for newly created AWS resources wherever tagging is supported, otherwise immediately afterward and verified.

## Stage 0: initial repository scaffold (this delivery)

- [x] Establish directory layout, README, conventions, ignore rules and roadmap.
- [x] Include the existing v1 lab metadata schema and offline `bin/validate-labs` validator.
- [x] Include the draft IAM policy-evaluation investigation as a reference skeleton, not a completed lab.
- [ ] Complete the first local commit, without including local configuration or evidence.

**Done when:** the staged scaffold is committed without changing unrelated work. The existing validator is a structural metadata checker; it is not an AWS configuration tool or lab runner. Its execution in the actual repository remains unverified until tested there.

## Stage 1: complete and exercise the first lab contract

- Preserve the existing `CONVENTIONS.md`, `schemas/lab.schema.json`, `bin/validate-labs`, and draft IAM investigation as the starting architecture.
- Run the existing validator against the combined repository and address only demonstrated contract failures.
- Turn the IAM policy-evaluation reference skeleton into a useful reproducible investigation, preserving the distinction between simulation, STS role assumption and actual S3 access.
- Document cleanup and its verification for future mutating labs; retain `cleanup: none` for this read-only draft.
- Add focused tests only when needed to demonstrate an actual lab contract.

**Done when:** one investigation can be followed and its claims checked without invented AWS results or unnecessary shared infrastructure.

## Stage 2: configure-first environment preparation

- Implement `./configure --check` as the first environment-configuration capability, separate from lab validation.
- Check local prerequisites without AWS calls or configuration writes.
- Then implement explicit, approved account configuration and a separate read-only `--doctor`, following the accepted configure contract.
- Use the operator's account, profile and Region as local, untracked input (for example `.local/`); do not assume universal defaults and do not commit account identifiers.
- Preserve unknown/not verified, redact diagnostics, do not modify shell startup files, test with mocked AWS responses.

**Done when:** the approved account context can be established deliberately and diagnosed without unintended mutations.

## Stage 3: guarded execution and evidence conventions

- Add sourced `lib/shell/aws-guard.sh` only when actual lab execution requires it.
- Verify identity before live operations; capture separate stdout and stderr for each attempt, outside Git, with concise diagnostics.
- Verify supported resource tagging and documented cleanup; never confuse simulated IAM permission with observed resource access.

**Done when:** the first actual lab demonstrates safe, reproducible, evidence-producing execution.

## Stage 4: extend investigations incrementally

- Add IAM, networking, security, compute, storage, resiliency and architecture labs as learning goals demand, grounded in AWS Well-Architected principles.
- Avoid a mandatory curriculum or unnecessary cross-lab coupling.
- Consider a generalized runner, evidence system or UI only if repeated lab usage demonstrates value.

## Explicit exclusions

No automatic AWS provisioning, cost-incurring resources, account switches, Git staging/commit/push, framework-first implementation, or speculative existing resource claims. Configuration implementation is **not part of Stage 0**.
