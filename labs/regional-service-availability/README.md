# Regional service availability

## Question
Does the choice of Region limit which AWS services I can use, and how far can I trust the source that tells me?

## Knowledge goals
Course assumption: these goals come from the module 4 plan for day 1 (architecture requirements, Well-Architected, Regions).

- Region selection is an architecture decision with constraints: service availability is one requirement alongside latency, data residency, cost and resilience.
- Tell three things apart: a service *exists* in a Region, my account *may use* it, and my organization *permits* it.
- Judge an information source: official and documented versus official but unsupported.

## Objectives
1. Compare the services listed for `eu-north-1` with a second Region and explain the differences.
2. Check that the course-relevant services are listed in both Regions, including global services.
3. Verify at least three results against official service documentation.
4. Show with read-only calls in `eu-north-1` that "available" is not the same as "permitted".

## Prerequisites
Git Bash, `curl`, Python 3 (for the analysis only). Part C also needs AWS CLI v2, an SSO login and the local config described under Account context. No other lab is required.

## Account context
Parts A and B make **no AWS API calls**: the script downloads a public data file over HTTPS. Part C makes read-only calls to `eu-north-1` only, with the expected account and profile read from `.local/aws-lab.env` (ignored by Git, no credentials):

```
AWS_LAB_EXPECTED_ACCOUNT=<12-digit account id>
AWS_LAB_PROFILE=<SSO profile name>
AWS_LAB_REGION=eu-north-1
```

Before Part C, run `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`, then confirm the account: `aws sts get-caller-identity --query Account --output text --profile "$AWS_LAB_PROFILE" --region eu-north-1` must equal `$AWS_LAB_EXPECTED_ACCOUNT`.

## Cost
`zero-expected`: a file download and `List*`/`Describe*` calls on empty or absent resources. This is an expectation, not a measurement. Check Billing separately if you need evidence.

## Mutation
`read-only`. Nothing is created or changed in AWS. Local files are written only to the evidence workspace.

## Hypothesis
Write your answers in `<workspace>/regional-service-availability-notes.md` **before** running anything. The workspace is `$COLLAB_DOWNLOAD`, otherwise `../.dx` relative to this repository.

| ID | Question | My hypothesis |
| --- | --- | --- |
| H1 | Which Region lists more services, `eu-north-1` or the comparison Region (default `eu-west-1`)? By roughly how many? | |
| H2 | What kind of services are missing from the smaller list (core, AI/ML, end-user, specialized)? | |
| H3 | Are S3, EC2, RDS, DynamoDB, Lambda and CloudFront listed in both? | |
| H4 | Are global services (IAM, Route 53, Organizations, CloudFront) listed per Region? | |
| H5 | If a service is listed for `eu-north-1`, can I call it in this account? | |
| H6 | How reliable is the source: will three spot-checks against the documentation agree? | |

## Run
### Choice of source
Reference from an earlier attempt, not re-run here: `ssm get-parameters-by-path` under `/aws/service/global-infrastructure/` is blocked for this account by an organization service control policy. Other options considered:

| Option | Why not the main method |
| --- | --- |
| AWS Price List API (`aws pricing`) | The AWS General Reference ("Billing and Cost Management endpoints and quotas", checked 23 December 2026) lists its endpoints in `us-east-1`, `ap-south-1` and `eu-central-1`, none in `eu-north-1`, which is the only API Region this lab may use. It also describes priced offers, not availability. |
| Service documentation pages ("service endpoints and quotas" in the AWS General Reference) | Official and documented, but one service at a time. Used for the spot-checks. |
| Data file behind the "AWS Services by Region" page (`api.regional-table.region-services.aws.a2z.com/index.json`) | **Main method.** Official source of the page, but undocumented: its metadata says it is intended for use on aws.amazon.com only, with no guarantee of accuracy or availability, and third-party projects report that its format has changed before. The script therefore checks the structure and says `NOT VERIFIED` if it does not match. |

### Part A and B: download and compare
From the repository root in Git Bash:

```bash
bash labs/regional-service-availability/scripts/run.sh
COMPARE_REGION=eu-central-1 bash labs/regional-service-availability/scripts/run.sh
```

Each run creates `regional-service-availability-<UTC time>-<pid>/` in the workspace with `regional-table.json`, `download.*` (stdout, stderr, exit code), `analysis.stderr.txt`, `only-<region>.txt` and `report.txt` (SHA-256 of the exact file, file metadata, counts, differences, course-relevant services, evidence limits).

### Part B: spot-check
Pick three results: one listed in both Regions, one listed in only one, and one global service. For each, find the service's own documentation page and check the Region against it. Record the page title and what you found in your notes. Disagreement between the file and the documentation is a finding.

### Part C: available is not permitted
Load the local values (sets `AWS_LAB_*` only) and run three read-only calls:

```bash
. .local/aws-lab.env
aws dynamodb list-tables --profile "$AWS_LAB_PROFILE" --region eu-north-1
aws lambda list-functions --query "Functions[].FunctionName" --profile "$AWS_LAB_PROFILE" --region eu-north-1
aws rds describe-db-instances --query "DBInstances[].DBInstanceIdentifier" --profile "$AWS_LAB_PROFILE" --region eu-north-1
```

Save stdout and stderr separately for each call, for example `aws ... > dynamodb.stdout.json 2> dynamodb.stderr.txt; echo $? > dynamodb.exit.txt`. An empty list means the service is reachable and you own nothing there. An `AccessDenied`-type error means something other than service existence stops you. Read the error text to see which policy type is named, and mask account IDs and ARNs before sharing it.

## Verify
Fill in after the run, from your own files. Mark each row *observed*, *documented* (source named) or *not verified*.

| ID | Expected (before) | Observed or documented (file, value) | Explanation of any difference |
| --- | --- | --- | --- |
| H1 | | | |
| H2 | | | |
| H3 | | | |
| H4 | | | |
| H5 | | | |
| H6 | | | |

Also check: `report.txt` shows `http=200` and no `NOT VERIFIED`; the structure line reports zero unreadable rows, or you can explain them; the SHA-256 line is recorded in your notes next to any conclusion that depends on this file; `git status` shows no raw output in the repository.

## Cleanup
No AWS resources are created. Keep the evidence directory outside Git while you need it, then delete it. Verify with `git status` that the repository contains no raw output.

## Findings
Your own findings go here once you have run the lab. Keep *expected*, *documented*, *observed* and *concluded* separate, and end with open questions.

- Analysis: _not yet recorded_
- Conclusions: _not yet recorded_
- Open questions: _not yet recorded_

### Reference evidence (not your observation)
- Reported from an earlier attempt and not re-run: `ssm get-parameters-by-path` for the global-infrastructure parameters was denied by an organization service control policy. A denial shows an access restriction, not that the data is missing.
- No service-availability results are included here. Use your own run and your own spot-checks.

### Open questions to carry forward
- The file lists services, not features. How do you check that a *feature* you need exists in the Region you chose?
- Which requirement would justify a Region with fewer permitted services than another, and which would not? Take this into `region-az-decision-record`.
