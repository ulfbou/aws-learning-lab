# Route 53 resolution and routing

## Question
What answer does a client get for a name, which record and routing policy produced it, and how do public and private hosted zones change the answer depending on who asks?

## Objectives
1. Predict the answer, answer source (public or private zone) and the record that produced it.
2. Explain alias versus CNAME, including why the zone apex needs an alias.
3. Compare simple, weighted, latency, failover and geolocation routing, and what each needs to be safe (health checks, defaults).
4. Explain split-horizon DNS and its main trap: a name present only in the public zone does not resolve inside an associated VPC.
5. Estimate failover time as detection time plus TTL, and decide what to tune.

Course link: module 4, week 1, Friday (Route 53 basics). Well-Architected: Reliability (failover), Security (internal names), Performance (latency routing).

## Prerequisites
Python 3. No AWS access, no domain. `example.com` and `192.0.2.0/24` are documentation values.

## Account context
`none`. Local JSON only, **no AWS calls**. Creating hosted zones costs money per zone and domain registration costs money; both are **out of scope**.

## Cost
`zero-expected`.

## Mutation
`none`.

## Hypothesis
Write answers in `<workspace>/route53-notes.md` before the first run.

| ID | Question | My prediction |
| --- | --- | --- |
| D1, D2 | Can a CNAME exist at the apex, or beside other records? | |
| D5 | `www` is a CNAME to a 90/10 weighted name. What does one client see? | |
| D9, D10 | Failover with a 30 s check interval, 3 failures, TTL 60 versus 300. Worst case? | |
| D12, D13 | Geolocation with and without a default record. | |
| D15 | Internal name queried from the internet. | |
| D16, D17 | Name in both zones, and name only in the public zone, queried inside the VPC. | |
| D18 | VPC associated with the private zone but DNS hostnames off. | |

## Run
```bash
python bin/dns-eval labs/route53-resolution-and-routing/scenarios/resolution-and-routing.json
bash labs/route53-resolution-and-routing/scripts/run.sh   # separate stdout, stderr, exit files in the evidence workspace
```
Exit status 0: all simulated answers match the stated expectation; 1: mismatch; 2: unusable input. Each result shows notes that explain how the answer was chosen.

**Change one thing.** Copy the scenario to your workspace: mark the weighted `v2` unhealthy; remove the geolocation default; add `www` to the private zone; set `public_fallback` to `true` on the private zone (the model implements the documented fallback, D17 then changes); change the TTL. Predict first.

**Optional read-only check (needs approval, not run here).** `aws route53 list-hosted-zones` and `aws route53 list-resource-record-sets` read existing zones; Route 53 is a global service, and the API Region restriction still applies to the call. `dig` or `nslookup` against a name you own shows an actual answer. Neither is run by this lab.

## Verify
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
| No CNAME at the apex; a CNAME name has no other records; alias is allowed at the apex | Documented: Route 53 Developer Guide, "Supported DNS record types" (read 25 December 2026). |
| Private hosted zones need `enableDnsSupport` and `enableDnsHostnames` | Documented: "Considerations when working with a private hosted zone" (read 25 December 2026). |
| The most specific associated private zone answers; a missing name returns NXDOMAIN without public fallback, NODATA when the name exists without the type; optional public DNS fallback exists | Documented: same page. |
| Weighted shares, failover selection, geolocation matching order, TTL caching, health-check behavior when all records are unhealthy | **Not re-read.** Expectations. The "both unhealthy" outcome for failover is explicitly marked unverified in the output. |
| Worst-case failover = interval x threshold + TTL | Plain arithmetic by the author; not an AWS guarantee. Health checker locations, propagation and resolver behavior add time. |
| Latency table | **Scenario assumption**, not AWS data. Real latency routing uses AWS measurements. |

### Simulated reference results (not your observation)
`expect` values are the author's reasoning, plus documented rules where marked above.

### Not modeled
Multivalue and geoproximity routing, evaluate-target-health on alias records, health check types, Resolver endpoints and forwarding rules (a Resolver rule overrides a private zone for the same domain, documented), DNSSEC, TTL on alias records, negative caching, CNAME chains across zones, IPv6, delegation, on-premises resolution.

### Trade-offs to discuss
- Alias gives apex support and no per-query charge for AWS targets (documented in the pricing page, not re-read); CNAME works anywhere but not at the apex.
- A low TTL shortens failover and increases query volume and dependence on the DNS service. Failover time is bounded below by the check interval.
- Split-horizon keeps internal names private and doubles the records you maintain. Public fallback reduces the trap and re-exposes lookups of internal names to the public zone.
- DNS failover is coarse. A load balancer with health checks inside a Region reacts faster, and DNS is for Region-level or site-level decisions.

### Open questions
- What changes when the private zone is associated with many VPCs in many accounts?
- How do Resolver endpoints and rules interact with the zones modeled here?
- Which client behavior (cached answers, connection reuse) makes real failover slower than the arithmetic?
