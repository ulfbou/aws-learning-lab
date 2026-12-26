# IAM policy evaluation

## Question
How do explicit and implicit denies affect IAM custom-policy simulations?

## Objectives
Distinguish `allowed`, `implicitDeny`, and `explicitDeny` using AWS IAM Policy Simulator.

## Prerequisites
AWS CLI v2, a configured temporary-credential profile with permission to call `iam:SimulateCustomPolicy`, and Bash. No S3 bucket is needed.

## Account context
Use an explicitly selected, locally configured AWS profile. Confirm identity with `aws sts get-caller-identity` before AWS calls. Never commit account identity.

## Cost
`zero-expected`: simulation only; no AWS resource creation. Confirm actual costs separately if required.

## Mutation
`read-only`: AWS simulation and identity inspection only. Local files may be written in the designated execution workspace.

## Run
From the designated external workspace, use AWS CLI `iam simulate-custom-policy` with policy JSON supplied as a **string**, e.g. `--policy-input-list "$(cat policy.json)"`. Create a policy document appropriate for the experiment first. Keep separate stdout and stderr. This is a reference skeleton, not yet a runnable lab.

## Verify
Record action, resource ARN, expected decision, actual `ResourceSpecificResults` decision, and AWS CLI exit status. Do not equate simulated permissions with real S3 access.

## Cleanup
No AWS resources created. Remove local scratch files only after preserving relevant evidence.

## Findings
No execution evidence is included. Status remains `draft`.

## Offline interactive variant
The [interactive investigation](../../README.md#tools) uses a curated fixture and local model; it does not invoke the AWS IAM Policy Simulator or establish live authorization.
