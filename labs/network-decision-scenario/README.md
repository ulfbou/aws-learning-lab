# Network design decision scenario

## Question
For one abstract workload (a web front end, a private application tier and an isolated data tier, storing large objects durably), which network decisions satisfy the requirements, and what does each decision give up?

## Objectives
1. Derive network decisions from stated requirements and show which requirement drives each one.
2. Verify the decisions with the four offline models of this module: addressing, traffic paths, private service access and naming.
3. Compare at least one alternative per decision on security, reliability, cost and operational effort, and say what would change the choice.
4. Write a short decision record that separates simulated, documented and not-verified claims.

Course link: module 4, week 1, Friday (summary network decisions in a bounded scenario). The workload is deliberately generic. It shares characteristics with a long-term file-preservation service (durable object storage, private tiers, shared access) without assuming that anything is being built.

## Prerequisites
Complete or skim the labs `vpc-cidr-subnet-design`, `vpc-traffic-path-evaluation`, `vpc-endpoint-private-access` and `route53-resolution-and-routing`. This lab reuses their tools and scenario format and adds no new model.

## Account context
`none`. Local JSON only, **no AWS calls**.

## Cost
`zero-expected`. Nothing is created. NAT gateways, interface endpoints and hosted zones carry charges and are out of scope.

## Mutation
`none`.

## Requirements (the scenario, not facts about any real system)
| ID | Requirement | Pillar |
| --- | --- | --- |
| R1 | Users reach the service over HTTPS from the internet. | Security |
| R2 | The application and data tiers must not be directly reachable from the internet. | Security |
| R3 | The data tier accepts connections only from the application tier. | Security |
| R4 | A single AZ failure must not stop the service. | Reliability |
| R5 | The application downloads packages and calls an external API. | Operations |
| R6 | The application reads and writes large objects in S3 and reads a secret. | Cost, Security |
| R7 | The database is addressed by a stable internal name. | Operations |
| R8 | A static status page must stay available if the application fails. | Reliability |
| R9 | The network is to be connected to an office network later. | Operations |

## Hypothesis (a decision record, written before running)
Write answers in `<workspace>/network-decision-notes.md`.

| Decision | My choice and the requirement behind it | Alternative and why not |
| --- | --- | --- |
| Address plan (R4, R9) | | |
| Subnet tiers and AZ spread (R2, R3, R4) | | |
| Internet entry (R1) | | |
| Internet egress for the app (R5) | | |
| Path for S3 and the secret (R6) | | |
| Internal and public naming (R7, R8) | | |

## Run
```bash
python bin/cidr-plan run labs/network-decision-scenario/scenarios/cidr.json
python bin/vpc-path run labs/network-decision-scenario/scenarios/paths.json
python bin/endpoint-path labs/network-decision-scenario/scenarios/endpoints.json
python bin/dns-eval labs/network-decision-scenario/scenarios/dns.json
bash labs/network-decision-scenario/scripts/run.sh   # all four, separate stdout, stderr and exit files in the evidence workspace
```
Each tool exits 0 when its simulated results match the stated expectations.

**Change one decision.** Copy the scenarios to your workspace and change one: add a NAT gateway per AZ (extend `paths.json` to two app subnets); remove the NAT and list what breaks (R5); move the database into the app subnet and see which control still holds; add the S3 gateway endpoint to the data subnet's route table; give `status` a longer TTL. Update your decision record with the result.

## Verify
| Requirement | Decision | Simulated result (tool and id) | Documented? | Not verified |
| --- | --- | --- | --- | --- |

Check that every requirement is covered by a result or listed as not covered. R4 and R9 are only partly covered (see below).

## Cleanup
No AWS resources are created. Delete your evidence directory when finished.

## Findings
No AWS execution evidence is included. Status remains `draft`.

### What the scenario files show
- `cidr.json` N1 passes and N2 fails: saving a second AZ saves NAT and transfer cost and removes R4.
- `paths.json` T1 to T7 trace R1 to R3 and R5: the only internet entry is the load balancer, the data tier admits only the app tier's security group, egress for the app goes through NAT.
- `endpoints.json` S1 and S2: S3 over the gateway endpoint keeps bulk bytes off the NAT; a secret over an interface endpoint is a cost question.
- `dns.json` M1 to M6: alias at the apex, an internal name in the private zone, the split-horizon trap (M5) and a failover worst case (M6).

### Coverage gaps (each is also an open investigation)
- **R4:** the models check subnet spread but not what happens when an AZ fails. The scenario has one NAT gateway in one AZ. That NAT is a single point of failure for R5, and a second NAT in each AZ is a cost and design decision the models do not evaluate.
- **R9:** only the address overlap check covers the future office connection. VPN, Direct Connect, peering and Transit Gateway are week 8 topics.
- **R6:** IAM permissions for S3 and the secret are covered by `iam-evaluation-layers`, not here.
- No encryption, WAF, load balancer behavior or health checks are modeled.

### Decision record template (fill in with your own conclusions)
For each decision: context and requirement; options considered; choice; consequences (security, reliability, cost, operations); evidence (simulated, documented, not verified); what would make you revisit it.

### Trade-offs to discuss
- One NAT per AZ versus one shared NAT: resilience and cross-AZ traffic versus hourly cost.
- Default-open NACLs with strict security groups versus a strict NACL layer: operational simplicity versus defense in depth.
- Endpoints versus NAT for AWS services: lower cost and a smaller egress surface versus the work of managing endpoints and policies.
- DNS-level failover versus load balancer health: simplicity versus speed and scope.

### Open questions
- What is the smallest change that removes the single NAT gateway as a single point of failure, and what does it cost?
- Which of these decisions would differ for a workload with unpredictable object sizes or with strict long-term durability and cost goals?
- Which evidence would you want from a real, authorized deployment before calling any of these decisions verified?
