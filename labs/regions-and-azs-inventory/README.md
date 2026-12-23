# Regions and Availability Zones inventory

## Question
What does AWS's global infrastructure look like from inside my account, and how much of it can I actually see and use?

## Knowledge goals
Course assumption: these goals come from the module 4 plan for day 1 (architecture requirements, Well-Architected, Regions, Availability Zones, shared responsibility).

- Regions: what a Region is, which Regions exist, and what *opt-in* means.
- Availability Zones: how many a Region has, how zones are identified, and how they differ from Local Zones.
- Foundation for the Reliability pillar: an AZ is the unit you spread a workload across (used in `region-az-decision-record`).

## Objectives
1. List all Regions and separate opt-in status from "enabled in this account".
2. List the zones of `eu-north-1` and tell Availability Zones from Local Zones.
3. Explain why `ZoneId` and `ZoneName` are not interchangeable.
4. Practice AWS CLI output control: `--query` (JMESPath), `--filters`, `--output`.

## Prerequisites
AWS CLI v2, Git Bash, Python 3 (for the summary only), a working SSO login for the course profile, and a local config file (see Account context). No other lab is required.

## Account context
Course organization member account. API calls use **`eu-north-1` only**. The expected account and profile are read from `.local/aws-lab.env`, which is ignored by Git and contains no credentials:

```
AWS_LAB_EXPECTED_ACCOUNT=<12-digit account id>
AWS_LAB_PROFILE=<SSO profile name>
AWS_LAB_REGION=eu-north-1
```

The script stops before any inventory call if the identity check fails, the account differs from the expected one, or `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` or a different `AWS_PROFILE` is set in the shell. If the SSO session has expired, run `aws sso login --profile <profile>`.

## Cost
`zero-expected`: only `Describe*` and `GetCallerIdentity` calls, no resources. This is an expectation, not a measurement. Check Billing separately if you need evidence.

## Mutation
`read-only`. The script and the manual commands below create or change no AWS resources. Local files are written only to the evidence workspace.

## Hypothesis
Write your answers in `<workspace>/regions-and-azs-inventory-notes.md` **before** running anything. The workspace is `$COLLAB_DOWNLOAD`, otherwise `../.dx` relative to this repository. Look up the documented expectation first (search the AWS docs for "Regions and Zones" in the EC2 User Guide and for "specify which AWS Regions your account can use"), then record what you believe will happen.

| ID | Question | My hypothesis | Documented expectation (source) |
| --- | --- | --- | --- |
| H1 | How many Regions does `describe-regions --all-regions` return, and how many need opt-in? | | |
| H2 | Does the list without `--all-regions` contain the same Regions? Which statuses appear? | | |
| H3 | How many Availability Zones does `eu-north-1` have, and what are their ZoneIds? | | |
| H4 | Does the zone list contain anything that is not an Availability Zone? What? | | |
| H5 | Would `eu-north-1a` be the same physical zone in a classmate's account? | | |

## Run
From the repository root in Git Bash:

```bash
bash labs/regions-and-azs-inventory/scripts/run.sh
```

The script creates `regions-and-azs-inventory-<UTC time>-<pid>/` in the workspace, never overwriting earlier runs. For each call it saves `NAME.stdout.json`, `NAME.stderr.txt` and `NAME.exit.txt`, and it writes `report.txt` with the AWS CLI version, exit codes and a summary of successful calls only. Calls: `sts get-caller-identity`, `ec2 describe-regions --all-regions`, `ec2 describe-regions`, `ec2 describe-availability-zones --all-availability-zones`.

Then practice the CLI yourself against the same read-only API. Load the local values into the shell (this sets `AWS_LAB_*` variables only):

```bash
. .local/aws-lab.env
aws ec2 describe-regions --profile "$AWS_LAB_PROFILE" --region eu-north-1 --query "Regions[].RegionName" --output text
aws ec2 describe-availability-zones --all-availability-zones --profile "$AWS_LAB_PROFILE" --region eu-north-1 --query "AvailabilityZones[?ZoneType=='availability-zone'].[ZoneName,ZoneId]" --output table
aws ec2 describe-availability-zones --all-availability-zones --filters Name=zone-type,Values=local-zone --profile "$AWS_LAB_PROFILE" --region eu-north-1 --query "AvailabilityZones[].[ZoneName,ParentZoneName]" --output table
aws ec2 describe-availability-zones --zone-ids eun1-az1 --profile "$AWS_LAB_PROFILE" --region eu-north-1
```

Use double quotes around JMESPath expressions in Git Bash. Questions to answer with them: what is the difference between `--filters` (server side) and `--query` (client side)? Which result changes when you drop `--all-availability-zones`?

## Verify
Fill in after the run, from your own files. Mark each row *observed* (from a saved output file) or *not verified*.

| ID | Expected (before) | Observed (file, value) | Explanation of any difference |
| --- | --- | --- | --- |
| H1 | | | |
| H2 | | | |
| H3 | | | |
| H4 | | | |
| H5 | | not verifiable with one account | |

Also check: every `*.exit.txt` is `0` or its failure is explained from `*.stderr.txt`; `report.txt` says `Expected account verified: yes`; nothing under the repository changed (`git status`).

## Cleanup
No AWS resources are created. Keep the evidence directory outside Git for as long as you need it; delete it when you no longer do. Verify with `git status` that the repository contains no raw output.

## Findings
Your own findings go here once you have run the lab. Keep *expected*, *simulated*, *observed* and *concluded* separate, and end with open questions.

- Analysis: _not yet recorded_
- Conclusions: _not yet recorded_
- Open questions: _not yet recorded_

### Reference evidence (not your observation)
A single earlier run (23 December 2026, one account, `eu-north-1` only) is kept as a hint that the commands work. Read it **after** forming your hypotheses, and replace it with your own result.

- `describe-regions --all-regions` returned 35 Regions: 17 `opt-in-not-required`, 18 `not-opted-in`.
- `describe-availability-zones --all-availability-zones` in `eu-north-1` returned 5 zones: three Availability Zones (`eun1-az1` to `eun1-az3`, group `eu-north-1-zg-1`) and two Local Zones (groups `eu-north-1-cph-1` and `eu-north-1-hel-1`).
- In that earlier run a call to another Region (`us-east-1`) was denied by an organization service control policy. This lab does not repeat it.
- Not established by that run: whether the zone-name mapping differs between accounts, and which Regions are enabled for the account.

### Open questions to carry forward
- Which Regions are enabled for this account, and is that the same as which ones the organization lets you use?
- How should the number of AZs in a Region affect the design decision in `region-az-decision-record`?
