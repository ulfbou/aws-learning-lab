# VPC endpoints and private service access

## Question
How does a workload in a private subnet reach an AWS service, which path does it take, and which of routing, endpoint security group, endpoint policy and bucket policy can still stop it?

## Objectives
1. Predict the path (gateway endpoint, interface endpoint, NAT or internet gateway, none) for a client and service.
2. Explain why a gateway endpoint wins over a NAT route, and why an interface endpoint is decided by DNS rather than routing.
3. Separate **reachability** from **authorization**: network path, endpoint policy and bucket policy are independent controls, in addition to IAM.
4. Compare the cost and failure characteristics of the paths without quoting prices.
5. Recognize the failure modes: private DNS off, DNS hostnames off, endpoint security group, other-Region bucket, service without a gateway endpoint.

Course link: module 4, week 1, Thursday (private VPC endpoints). Well-Architected: Security (network protection, data perimeter), Cost optimization (NAT processing), Reliability.

## Prerequisites
Python 3. No AWS access. Useful first: `vpc-traffic-path-evaluation` (route selection) and `iam-evaluation-layers` (why a bucket policy is a separate layer).

## Account context
`none`. Local JSON only, **no AWS calls**. Bucket names, endpoint IDs and the account ID `111122223333` are invented.

## Cost
`zero-expected`. Creating endpoints or NAT gateways is **out of scope**: interface endpoints and NAT gateways are billed hourly, and this lab authorizes no resource creation.

## Mutation
`none`.

## Hypothesis
Write answers in `<workspace>/endpoint-notes.md` before the first run.

| ID | Question | My prediction (path and outcome) |
| --- | --- | --- |
| P1 | Local route only, calls S3. | |
| P4 | NAT route plus gateway endpoint route. Which path? | |
| P5b | Endpoint policy allows only one bucket. Request for another. | |
| P7 | Bucket requires the endpoint; the request arrives over NAT. | |
| P8, P8b | Bucket in eu-west-1, gateway endpoint only, then with NAT. | |
| P9 | S3 endpoint exists; the service is DynamoDB. | |
| I2 | Interface endpoint with private DNS off. | |
| I4 | Private DNS on, VPC DNS hostnames off. | |
| I5 | A NAT subnet calls a service that has an interface endpoint. | |

## Run
```bash
python bin/endpoint-path labs/vpc-endpoint-private-access/scenarios/private-service-access.json
bash labs/vpc-endpoint-private-access/scripts/run.sh   # separate stdout, stderr, exit files in the evidence workspace
```
Exit status 0: every simulated (path, outcome) pair equals the stated expectation; 1: mismatch; 2: unusable input. Each result lists notes (why that path) and a qualitative cost note.

**Change one thing.** Copy the scenario to your workspace. Remove the NAT route from `rtb-both` (P4); add a Deny to `only-app-data` (P5a); set `private_dns` to `true` on `vpce-if-sqs` (I2); add a bucket in another Region with `require_vpce` (P7 plus P8). Predict first.

**Optional read-only check (needs approval, not run here).** In an account where endpoints already exist, `aws ec2 describe-vpc-endpoints --region eu-north-1` and `aws ec2 describe-route-tables --region eu-north-1` show the real routes. Compare them with the model's assumptions with `bin/vpc-path route <file> <ip>` only for CIDR routes; prefix-list routes are not covered by that command. Keep raw files outside Git.

## Verify
Label each row *simulated*, *documented* (source) or *observed* (your own output) or *not verified*.

| ID | Predicted | Simulated | Documented | Observed | Difference explained |
| --- | --- | --- | --- | --- | --- |

Also check `python -m pytest tests/test_network_labs.py` and that `git status` shows no raw output in the repository.

## Cleanup
No AWS resources are created. Delete your evidence directory when finished.

## Findings
No AWS execution evidence is included. Status remains `draft`.

### Rules and where they come from
| Rule | Basis |
| --- | --- |
| Gateway endpoints add a prefix-list route to chosen route tables, win over 0.0.0.0/0, are free, only for S3 and DynamoDB, and apply to the current Region only | Documented: PrivateLink guide, "Gateway endpoints" (read 25 December 2026). Traffic for another Region follows the default route (P8, P8b). |
| Interface endpoint: private DNS needs DNS support and DNS hostnames; own security group; billed hourly and per GB | **Not re-read** in this session. Expectation to check against the PrivateLink "Interface endpoints" and VPC DNS pages. |
| Endpoint policy filters requests through the endpoint; the default allows everything | **Not re-read.** Expectation. |
| Bucket policy can require a specific endpoint (`aws:SourceVpce`) | **Not re-read.** Modeled as one special case, not as general Conditions. |
| Interface endpoints are reached VPC-wide through DNS, regardless of the client subnet's routes (I5) | Inference from how DNS answers work. **Not verified.** |

### Simulated reference results (not your observation)
The `expect` values are the author's reasoning. Agreement shows the model is consistent, not that AWS agrees.

### Not modeled
Security groups and NACLs for the client and for the prefix list; endpoint cross-AZ placement and cross-AZ data charges; on-premises or peered access to a gateway endpoint (a gateway endpoint is not reachable from outside the VPC, expectation); IPv6; endpoint policies with Conditions or principals other than `*`; VPC endpoint services and PrivateLink for your own services; S3 interface endpoints and their private DNS behavior; S3 access points.

### Trade-offs to discuss
- Gateway endpoints for S3 and DynamoDB are free and remove bulk traffic from NAT. They are the default recommendation when a workload moves objects.
- An interface endpoint costs per hour per AZ. It pays off for private-only subnets, compliance perimeters or high volume, and not for one rare API call.
- Removing the NAT improves the security posture (no general egress) and breaks everything that needs the internet: package mirrors, third-party APIs, OS updates. List those before removing it.
- A bucket policy that requires an endpoint is strong and easy to lock yourself out of (administration, replication, other accounts).

### Open questions
- How does the model change for S3 interface endpoints and for an on-premises client reaching S3 privately?
- Which Flow Logs fields would show P4 versus P2 in practice?
- Which controls here are detective rather than preventive, and what would you log?
