# VPC CIDR and subnet design

## Question
Which addressing and Availability Zone decisions made on day one are expensive to reverse, and how can a design be checked against them before anything is created?

## Objectives
1. Compute usable addresses per subnet and explain the five reserved ones.
2. Predict which of overlap, size limits, headroom and AZ spread a design violates.
3. Separate **AWS rules** (limits, reserved addresses, overlap) from **engineering policy** (headroom, AZ spread per tier).
4. Explain why a VPC CIDR overlap with a connected network blocks peering, Transit Gateway or VPN routing, and why that is hard to fix later.
5. Choose subnet sizes per tier (edge, application, data) with a stated growth assumption.

Course link: module 4, week 1, Tuesday (VPC design: CIDR, public and private subnets, two AZs). Well-Architected: Reliability (AZ spread), Security (segmentation).

## Prerequisites
Python 3 with the repository's dependencies. No AWS access. Useful first: `regions-and-azs-inventory` (AZ names versus AZ IDs).

## Account context
`none`. The model reads local JSON and makes **no AWS calls**. Address ranges are reference values; AZ identifiers (`eun1-az1`, `eun1-az2`) are labels for the scenario, not account data.

## Cost
`zero-expected`. Nothing is created in AWS.

## Mutation
`none`. No VPC, subnet or route is created. Creating a VPC is out of scope for this lab.

## Hypothesis
Write answers in `<workspace>/cidr-design-notes.md` ($COLLAB_DOWNLOAD, otherwise `../.dx`) before the first run. Cover the `expect` and `why` fields in the scenario.

| ID | Question | My prediction |
| --- | --- | --- |
| C1 | How many usable addresses in a /28? Is 20 hosts possible? | |
| C2 | Is a design with both private subnets in one AZ an addressing error? | |
| C3 | VPC `10.0.0.0/16`, office `10.0.0.0/8`. Can they connect? | |
| C5 | A /24 inside an existing /20 subnet: accepted? | |
| C6 | Is a `/8` VPC CIDR allowed? | |
| C7 | 200 hosts on a /24 with 30% headroom: enough? | |
| C8 | Is a publicly routable range allowed for a VPC? Is it wise? | |

## Run
From the repository root.

```bash
python bin/cidr-plan sizes
python bin/cidr-plan run labs/vpc-cidr-subnet-design/scenarios/design-variants.json
bash labs/vpc-cidr-subnet-design/scripts/run.sh     # same run, separate stdout, stderr and exit files in the evidence workspace
```
Exit status 0 means every design produced exactly the findings you stated, 1 means a mismatch, 2 means unusable input.

**Change one thing.** Copy the scenario to your workspace and edit one value at a time: move `private-b` to `eun1-az3`; shrink `private-a` to `/21`; add `need_hosts` growth; connect another network. Predict first, then run. Add a design for your own workload and state its growth assumption.

## Verify
Label each row *simulated* (design id), *documented* (page named) or *not verified*.

| ID | Predicted findings | Simulated findings | Documented? | Difference explained |
| --- | --- | --- | --- | --- |

Also check `python -m pytest tests/test_network_labs.py` passes and `git status` shows no raw output in the repository.

## Cleanup
No AWS resources exist. Delete your evidence directory when finished.

## Findings
No AWS execution evidence is included. Status remains `draft`.

### Rules and where they come from
| Rule | Basis |
| --- | --- |
| VPC and subnet IPv4 blocks are /16 to /28 | Documented: VPC User Guide, "VPC CIDR blocks" and "Subnet CIDR blocks" (read 25 December 2026). |
| Five reserved addresses per subnet (first four, last) | Documented: "Subnet CIDR blocks". |
| Subnets cannot overlap; an existing VPC CIDR cannot be resized, a secondary block can be added | Documented: "Subnet CIDR blocks" and "VPC CIDR blocks". |
| Overlapping CIDRs cannot be peered or reached through Direct Connect gateways | Documented for peering and Direct Connect gateway in "VPC CIDR blocks". The general statement for Transit Gateway and VPN is expectation. |
| A publicly routable VPC range is allowed; RFC 1918 is recommended | Documented: "VPC CIDR blocks". The risk text is the author's reasoning. |
| Headroom percentage, AZ spread per tier | **Engineering policy** supplied by the scenario, not an AWS rule. |

### Simulated reference results (not your observation)
`expect` values are the author's reasoning from the rules above.

### Not checked
Reserved VPC ranges (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`), the restrictions when adding secondary blocks, IPv6, the number of addresses consumed per resource (ENIs for load balancers, endpoints, Lambda or container workloads), Elastic IP and NAT gateway addresses, quotas, and whether a subnet can be resized (not confirmed in the pages read).

### Trade-offs to discuss
- Large private subnets and small public ones: public tiers hold few resources, but the private tier consumes addresses with every scaling step.
- Fewer, bigger subnets are simpler; more, smaller subnets give finer segmentation but fragment space and complicate routing and NACLs.
- Reserving unallocated space inside the VPC CIDR is cheap; adding a secondary block later is possible but constrained.
- A third AZ improves resilience and costs addresses, NAT or endpoint capacity and cross-AZ transfer. The scenario requires two, the Region has more.

### Open questions
- Which AWS services consume subnet addresses invisibly, and how many each?
- How would a shared, organization-wide address plan (IPAM) change these decisions?
- Is a /16 per VPC wasteful across many accounts, and what is the alternative?
