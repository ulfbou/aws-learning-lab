# IAM evaluation layers

## Question
When a request meets several IAM policy layers, which layer decides, in what order, and how does the principal named in a resource policy change which layers can still block it?

## Objectives
1. Predict `allowed`, `implicitDeny` or `explicitDeny` for a request and name the layer that decided it.
2. Explain why an explicit deny is checked before any allow, and why SCPs, permissions boundaries and session policies only limit while identity and resource policies grant.
3. Explain, for same-account requests, why a resource policy that names an IAM user, a role, or a role session gives three different results when a boundary or session policy is present.
4. Separate what the model **simulates**, what AWS **documents**, and what you **observe**.
5. Judge the trust-boundary and operations trade-offs of each layer.

Well-Architected: Security (identity foundation, least privilege, guardrails, permissions delegation).

## Prerequisites
Python 3, Git Bash or PowerShell. Optional Part C needs AWS CLI v2 and a login. Related but not required: the draft lab `iam-policy-evaluation` is the live-simulator counterpart to this offline model.

## Account context
`none` for Parts A and B: local JSON files only, **no AWS calls**. Scenario ARNs use the placeholder account `111122223333`. Part C is optional, read-only, restricted to `eu-north-1` as the API Region, and needs you to confirm identity first (`aws sts get-caller-identity`). Whether your role may call `iam:SimulateCustomPolicy` is **not verified**. Keep your real account ID out of Git; substitute it in your own copy of the exported files.

## Cost
`zero-expected`. Parts A and B run locally. `simulate-custom-policy` creates nothing. This is an expectation, not a measurement.

## Mutation
`none` as shipped. Part C is read-only and writes only to your evidence workspace. No IAM user, role, policy or bucket is created: the simulator takes policy text as input, so the real resources need not exist.

## Hypothesis
Write answers in `<workspace>/iam-evaluation-notes.md` **before** the first run. The workspace is `$COLLAB_DOWNLOAD`, otherwise `../.dx` next to this repository. Read the scenario files, but cover the `expect` and `why` fields.

| ID | Question | My prediction and deciding layer |
| --- | --- | --- |
| L2 | No Allow exists for PutObject. Is that an implicit or an explicit deny? | |
| L3a | `s3:*` is allowed and a Deny covers `secrets/*`. Which wins, and does order matter? | |
| L5 | A boundary allows `s3:Get*`, the user has no identity policy. Allowed? | |
| O2 | Identity policy allows everything, the SCP does not allow writes. Allowed? | |
| O3 | Same, for an action an SCP explicitly denies. Is the decision different from O2? | |
| O5 | A bucket policy names the user, the SCP lacks the Allow. Allowed? | |
| R2 | A bucket policy names the IAM user, the boundary allows only `iam:*`. Allowed? | |
| R5 | The bucket policy names the role instead, same boundary. Allowed? | |
| R7 | The bucket policy names the role session instead of the role, with a narrow session policy. Allowed? | |
| R9a, R9b | Federated user: the bucket policy names the IAM user, or the federated session. Which is limited by the session policy? | |

## Run
From the repository root.

### Part A: evaluate the scenarios
```bash
python bin/iam-eval run labs/iam-evaluation-layers/scenarios/layers.json
python bin/iam-eval run labs/iam-evaluation-layers/scenarios/org-controls.json
python bin/iam-eval run labs/iam-evaluation-layers/scenarios/resource-policies.json
```
Each experiment prints the request, the expected and simulated decision, the layer that decided, and one line per layer (`pass`, `skip`, `deny`). Exit status 0 means all simulated decisions equal the stated expectations, 1 means a mismatch (investigate it), 2 means unusable input. Batch form with separate stdout, stderr and exit files in your evidence workspace:

```bash
bash labs/iam-evaluation-layers/scripts/run.sh
```

The model **rejects** what it does not implement (`Condition`, `NotAction`, `NotResource`, `NotPrincipal`, `*` or account-root principals) instead of ignoring it.

### Part B: change one thing and re-predict
Copy a scenario to your workspace and change one value per attempt: move the SCP Deny out of level 2; add `iam:*` to the boundary in R5's principal; change R7's resource policy from the session ARN to the role ARN; give `alice-admin` a Deny with a narrower resource. Predict first, run, and record which layer changed. Write your own `expect` values; a mismatch between your expectation and the model is the signal.

### Part C: optional comparison with the IAM policy simulator (read-only, needs approval)
`export` writes input files for `aws iam simulate-custom-policy` and prints the command. It does not run AWS.

```bash
python bin/iam-eval export labs/iam-evaluation-layers/scenarios/resource-policies.json R2 --out "$COLLAB_DOWNLOAD/iam-sim-R2"
```
Replace the placeholder account ID in `command.txt` and the files with yours, in your workspace only. Confirm identity, then run the printed command from that directory; stdout, stderr and exit status go to separate files. Compare `EvalDecision` with the model's decision. Things to check before trusting the comparison:
- **Not verified:** whether `--caller-arn` accepts an assumed-role session ARN. If it does not, a role-session experiment cannot be compared like for like.
- **Not verified:** whether the simulator evaluates resource policies, boundaries and caller ARN the way the model assumes for every R experiment. A disagreement is a finding about the model or the simulator, not automatically a bug.
- Session policies, SCPs and RCPs have no input in the export (it says so). Do not export O or session-policy experiments and call the result equivalent.
- The simulator is not a request to the service. A simulated `allowed` is not proof that a real S3 call would succeed.

## Verify
Label each row *simulated* (scenario file and experiment id), *documented* (source named) or *observed* (your own Part C output), or *not verified*.

| ID | Predicted | Simulated | Documented | Observed (Part C) | Difference explained |
| --- | --- | --- | --- | --- | --- |

Also check: `python -m pytest tests/test_iam_eval.py` passes; `git status` shows no raw output in the repository; your notes hold no real account ID or ARN.

## Cleanup
No AWS resources are created. Delete your evidence directory when finished and confirm `git status` shows no raw output.

## Findings
No AWS execution evidence is included. Status remains `draft`.

### What the model encodes and where it comes from
| Rule | Basis |
| --- | --- |
| Any explicit Deny in identity, boundary, session, SCP, RCP or resource policy ends evaluation; then RCPs, SCPs, resource policies, identity, boundary, session policy | Documented: IAM User Guide, "How AWS enforcement code logic evaluates requests to allow or deny access" (read 25 December 2026). |
| Boundary and SCP limit but never grant | Documented: IAM User Guide, "Permissions boundaries for IAM entities" (read 25 December 2026). |
| Resource policy naming an IAM user, role session or federated session ARN grants directly; naming the role ARN (or the user who federated) is still limited by boundary and session policy | Documented: same two pages. |
| A direct resource-policy grant still cannot pass an SCP or RCP | Follows the documented order (guardrails are checked before the resource policy). Not tested against AWS. |
| Every SCP level (root, OU, account) needs an Allow | Documented in the AWS Organizations SCP evaluation pages, **not re-read for this lab**. Treat as expectation. |
| Role grant needs no identity Allow (R4) | Read from the enforcement-logic page's wording ("limited by" only boundary and session policy). The simulator may differ; this is a good Part C check. |

### Simulated reference results (not your observation)
The `expect` values are the author's reading of the documentation. The model agreeing with them shows internal consistency, not that AWS agrees.

### Not modeled (each can change a real answer)
Conditions (including `aws:PrincipalArn`, `aws:SourceIp`, MFA), `NotAction`, `NotPrincipal`, `*` and account-root principals (the latter delegate to identity policies), cross-account requests (both sides must allow), IAM trust policies and KMS key policies (an explicit resource-side Allow is mandatory there), S3 ACLs and Block Public Access, VPC endpoint policies, service-linked roles and the management account (exempt from SCPs), policy variables.

### Trade-offs to discuss
- Boundaries let a delegated admin create roles safely (see the documented Zhang example) but add a second policy to reason about on every denial.
- Naming a session ARN or user ARN in a resource policy bypasses identity-side controls (R2, R7). That is useful for narrow data-perimeter grants and risky when copied loosely: a boundary is not a safe ceiling for resource-side grants.
- SCPs give central ceilings at the cost of invisible denials: a denial in O2 looks like a missing Allow unless you know to look at the Organization.
- Explicit Deny is the only layer that wins everywhere; overuse makes exceptions impossible to reason about.

### Open questions
- Does the simulator agree with R2, R4, R5 and R7? If not, which side is wrong?
- How do cross-account requests change R2 (both accounts must allow; does a user-ARN grant still bypass the caller's boundary)?
- Which Condition keys matter most for a family-sharing style workload (for example `aws:PrincipalOrgID`, `aws:SourceVpce`), and how would they extend the model without turning it into a policy engine?
- How would CloudTrail `errorMessage` text for each denial type confirm which layer decided?
