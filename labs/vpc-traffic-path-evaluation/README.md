# VPC traffic path evaluation

## Question
When a packet is sent in a VPC, which control decides its fate, in which order are the controls evaluated, and which one-line misconfiguration breaks a connection that every other control permits?

## Objectives
1. Predict, before running anything, whether a flow is `established`, `forward-blocked` or `return-blocked`, and name the control that decides it.
2. Explain why security groups (stateful, allow-only, instance level) and network ACLs (stateless, ordered, allow and deny, subnet edge) fail differently.
3. Apply route selection: longest prefix first, blackhole routes that still match, and tie-breaking at equal prefix length.
4. Separate what the model **simulates** from what AWS **documents** and from what you **observe** in your own account.
5. Weigh the trade-offs: SG references versus CIDRs, NACLs as a second layer versus operational cost, NAT per AZ versus shared.

Well-Architected: Security (defense in depth, least privilege, network protection) and Reliability (single points of failure in NAT and routing).

## Prerequisites
Python 3 with the repository's `pytest`, `PyYAML` and `jsonschema` (already used by the other tools). Git Bash or PowerShell. Optional Part C also needs AWS CLI v2 and a login. No other lab is required.

## Account context
`none` for Parts A and B: the model reads local JSON files and makes **no AWS calls**. Part C is optional, read-only, restricted to `eu-north-1`, and requires you to confirm the account with `aws sts get-caller-identity` first. Whether your role may call the `ec2:Describe*` actions is **not verified**; a denial is a result, not a failure. Never commit account IDs, ARNs or raw output. The scenarios use documentation address ranges (`198.51.100.0/24`, `203.0.113.0/24`) and invented identifiers.

## Cost
`zero-expected`. Parts A and B run locally. Part C makes `Describe*` calls only. This is an expectation, not a measurement. No resource in this lab is created, so nothing can be left running.

## Mutation
`none` as declared in `lab.yaml` for the lab as shipped. Part C is read-only and writes output only to your evidence workspace. Creating a VPC, NAT gateway or instance is **out of scope**: a NAT gateway is billed hourly and EC2 is not allowed in this course environment.

## Hypothesis
Write answers in `<workspace>/vpc-traffic-path-notes.md` **before** the first run. The workspace is `$COLLAB_DOWNLOAD`, otherwise `../.dx` next to this repository. Read `scenarios/*.json` first: each experiment has a question and a flow, but its `expect` and `why` are the author's answer. Cover them with your own.

| ID | Question | My prediction |
| --- | --- | --- |
| B2 | A public-looking SG rule on a host with no public IPv4: reachable from the internet? | |
| B4 | Routing and NACLs allow web to db. What stops it? | |
| B5 | The db SG has no outbound rules. Does the reply from db still arrive? | |
| F1 | NACL allows inbound 443 and outbound 443. Does a client connect? | |
| F2a | A deny at rule 200 sits after an allow at rule 100. Is the client blocked? | |
| F3 | Instance has a public IPv4 but its subnet has no IGW route. What breaks, request or reply? | |
| F4 | `0.0.0.0/0` points to a deleted NAT gateway (blackhole). Does a less specific route take over? | |
| F6 | Only the NAT subnet's NACL is strict. Does the private subnet's own NACL matter? | |
| F7b | A `/24` blackhole sits inside a propagated `/12`. Which wins? | |
| F8a | Same subnet, NACL denies everything. Can two instances talk? | |

## Run
From the repository root.

### Part A: evaluate the scenarios
```bash
python bin/vpc-path run labs/vpc-traffic-path-evaluation/scenarios/tiered-baseline.json
python bin/vpc-path run labs/vpc-traffic-path-evaluation/scenarios/failure-cases.json
```
Each experiment prints both legs, one line per check (`allow`, `deny`, `info`) with the rule that decided it. Exit status 0 means every simulated outcome equals the stated expectation, 1 means a mismatch (inspect it, do not hide it), 2 means unusable input. The offline batch form writes stdout, stderr and exit status to separate files in the evidence workspace:

```bash
bash labs/vpc-traffic-path-evaluation/scripts/run.sh
```

### Part B: change one thing and re-predict
Copy a scenario into your workspace and change **one** value per attempt. Suggestions: add an outbound ephemeral rule (`1024-65535`) to `acl-443-only` (F1); renumber the deny in `acl-order-bad` to 90 (F2a); point `rtb-blackhole` at `nat-private` (F4, then F5); add `0.0.0.0/0` to `sg-db` inbound (B4). Write the prediction first, run `python bin/vpc-path run <your-copy>`, and record which check changed. Add your own `expect` values: a mismatch between your expectation and the model is the useful signal.

### Part C: optional read-only comparison (needs approval and permissions; not run by this lab)
Compare the model's route rule with AWS's answer for a VPC you own. Confirm identity first, then:

```bash
aws ec2 describe-route-tables --region eu-north-1 --profile "$AWS_LAB_PROFILE" --output json > rtb.stdout.json 2> rtb.stderr.txt; echo $? > rtb.exit.txt
python bin/vpc-path route rtb.stdout.json 8.8.8.8
```
Keep the files outside Git. Predict the target for three destinations, including one inside the VPC CIDR and one that matches two routes, then compare with the output. The `route` command reads only `DestinationCidrBlock` routes and reports the rest as skipped. Reachability needs more than routes: this part does not test packets and does not prove reachability. A live packet test needs resources the lab does not authorize.

## Verify
Fill in after the run. Label each row *simulated* (model output, file and experiment id), *documented* (source named) or *observed* (your own AWS output, Part C only), and *not verified* where you have nothing.

| ID | Predicted | Simulated | Documented | Observed | Difference explained |
| --- | --- | --- | --- | --- | --- |

Also check: `python -m pytest tests/test_vpc_path.py` passes; `git status` shows no raw output in the repository; no real account ID or ARN is in your notes.

## Cleanup
No AWS resources are created. Delete your evidence directory when finished and confirm `git status` shows nothing under `labs/` you did not intend to change.

## Findings
No AWS execution evidence is included. Status remains `draft`.

### What the model encodes, and its basis
| Rule | Basis |
| --- | --- |
| Most specific route wins; a blackhole route still matches | Documented (VPC User Guide, route tables, route priority). Re-check the exact wording before relying on tie-breaks between equal prefixes. |
| NACL rules by ascending number, first match wins, final `*` deny; stateless | Documented (VPC User Guide, network ACLs). |
| Security groups allow-only, stateful, union across groups; SG reference matches member private IPs | Documented (VPC User Guide, security groups). |
| NACL applies at the subnet edge, so same-subnet traffic skips it (F8a) | NACLs are documented as subnet-level. The same-subnet exemption was supported by a community answer in a 25 December 2026 search, not by a primary AWS page read for this lab. **Treat as unverified; it is the best candidate for a live check.** |
| Public IPv4 is required for IGW internet access; a public NAT gateway needs an IGW route in its own subnet | Documented (IGW and NAT gateway pages). |
| Reply to an internet client must leave through the IGW (F3) | Documented as the "public subnet" definition. The model's wording about replies is an inference. |

### Simulated reference results (not your observation)
The shipped expectations are the author's reasoning from the rules above. The simulator agreeing with them shows the model is internally consistent, **not** that AWS agrees. 7 baseline and 13 failure experiments match in the author's offline test run; tests: `tests/test_vpc_path.py`.

### Not modeled (each can change a real answer)
IPv6 and egress-only IGW; prefix lists; VPC endpoints, peering, Transit Gateway and their far-side rules; ICMP type and code; NACL ephemeral ranges differ by client OS and NAT; NAT port translation; SG connection-tracking exceptions (untracked flows); more-specific-than-local routes; Network Firewall; reachability from the internet's side; Reachability Analyzer (which would give an authoritative answer but has its own cost and is not authorized here).

### Trade-offs to discuss
- SG references (B3, B4) enforce tiers without maintaining CIDRs, but only inside what routing already delivers.
- NACLs add a stateless second layer at the cost of ephemeral-port rules (F1, F6) and rule-number discipline (F2). A default-open NACL with tight SGs is simpler to operate.
- A NAT gateway per AZ removes a cross-AZ dependency and cost path; a single shared NAT is cheaper and a single point of failure (F4 shows what a deleted NAT looks like).

### Open questions
- Does a more specific route than `local` change same-VPC delivery, and how does the model's tie-break handle it?
- Is the same-subnet NACL exemption (F8a) stated by AWS, and does it hold for all ENI types?
- Which of these failures would VPC Flow Logs and Reachability Analyzer each show, and at what cost?
- How would the same investigation change with Transit Gateway, where route tables multiply?
