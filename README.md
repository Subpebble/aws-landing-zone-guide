# AWS Landing Zone — How Much Damage Can One Compromised Account Do?

![AWS](https://img.shields.io/badge/AWS-Organizations%20%7C%20Control%20Tower-FF9900?logo=amazonaws&logoColor=white)
![Domain](https://img.shields.io/badge/domain-cloud%20%2B%20security-2ea44f)
![Type](https://img.shields.io/badge/type-mini--research-blue)
![Code](https://img.shields.io/badge/code-Python%203%20(stdlib%20only)-3776ab)

> **TL;DR** — One AWS account is a garage: everything you own in one room,
> one lock. A **landing zone** is a planned city: separate buildings
> (accounts) in zoned districts (Organizational Units), with traffic laws
> (Service Control Policies) nobody can break. This study measures what
> that buys you. An attacker with admin in one workload account can pull
> off **12/12** dangerous actions in a single-account setup, **8/12** with
> many accounts but no guardrails, and only **2/12** in a landing zone —
> and the 2 that remain are trapped inside the compromised account. A
> second simulation shows why new accounts should be stamped out by an
> **account factory**, not set up by hand: of 50 new accounts, manual setup
> leaves only **2.9** fully compliant with an 8-control security baseline,
> versus **42.6** from a factory.

![Architecture](architecture.svg)

---

## 1. The question

Every team eventually asks: *"Should we just use one AWS account?"* One
account is simpler — until a leaked key, a bad deploy, or a curious intern
touches production. The real question is quantitative: **when (not if) one
account is compromised or misconfigured, how far does the damage spread,
and which mechanism stops which part of it?**

## 2. Background, in plain words

Think of a city. A single account is one giant warehouse: dev experiments,
production databases, audit logs, and the billing office all share one
door. A landing zone splits the city into districts, each with its own
buildings:

| City idea | AWS idea | What it means |
|---|---|---|
| A building with its own lock | **AWS account** | A hard isolation boundary: credentials, billing, and resources inside cannot reach outside unless explicitly allowed |
| A district (residential, industrial) | **Organizational Unit (OU)** | A group of accounts that share the same rules — e.g. `Workloads`, `Sandbox`, `Security` |
| Traffic laws for a whole district | **Service Control Policy (SCP)** | A permission *ceiling*: even an admin in the account cannot do what the SCP denies. SCPs never grant access; they only filter |
| The city planning office | **AWS Control Tower** | An opinionated setup that builds the districts, guardrails, and dashboards for you |
| A building-permit stamp machine | **Account Factory / AFT** | New accounts are vended from a template, born with the security baseline already applied |
| One city ID card | **IAM Identity Center** | One login, with permission sets per account — no long-lived IAM users scattered around |
| The locked city archive | **Log Archive account** | Org-wide CloudTrail + Config logs shipped to an account nobody deploys into, so attackers cannot erase their tracks |

Guardrails come in three flavours. **Preventive** guardrails (SCPs) block
the action before it happens — *"nobody may disable CloudTrail."*
**Detective** guardrails (AWS Config rules) notice afterwards — *"alert if
a bucket becomes public."* **Proactive** guardrails (CloudFormation hooks)
check at deploy time — *"refuse an unencrypted database."*

## 3. Method

[`landing_zone_sim.py`](landing_zone_sim.py) (Python 3, standard library
only) runs two experiments:

**Experiment A — attack checklist.** An attacker gains admin in one
workload account (`Dev`) inside a 12-account organisation (management, log
archive, audit, network, shared services, dev, staging, prod, 4 sandboxes)
and tries 12 dangerous actions: delete the production database, read
production S3 data, stop the production fleet, disable CloudTrail, delete
centralised audit logs, leave the organisation to escape SCPs, launch GPUs
in a faraway region, create an admin IAM user, make a bucket public,
disable the Config recorder, assume a role into Prod, and mine crypto. We
score three foundations: single account, multi-account without SCPs, and
a full landing zone.

**Experiment B — account vending (Monte Carlo).** 50 new accounts are
created, each needing 8 baseline controls (CloudTrail on, Config on,
default EBS encryption, S3 Block Public Access, IMDSv2 enforced, root MFA,
password policy, approved-region SCP). Manual setup forgets each control
with probability 0.30; an account factory with 0.02. 2,000 trials each.
These probabilities are illustrative, not AWS measurements — the point is
the shape of the result.

## 4. Findings

### A. Isolation caps the blast radius; SCPs delete whole action classes

| Foundation | Attack actions succeeding | Accounts reachable |
|---|---:|---:|
| Single account, no guardrails | **12/12** | 12/12 |
| Multi-account, no SCPs | **8/12** | 1/12 |
| Landing zone (OUs + SCPs) | **2/12** | 1/12 |

Two different mechanisms do two different jobs, and the table separates
them:

- **Account isolation alone** (row 2) already saves production: deleting
  the prod database, reading prod data, stopping the prod fleet, and
  assuming a role into Prod all fail simply because Prod is a different
  building. Reachable accounts drop from 12 to 1.
- **SCPs** (row 3) then remove the *escape and cover-up* actions that
  isolation cannot: disabling CloudTrail, deleting centralised logs,
  leaving the organisation, launching GPUs in an unapproved region, making
  a bucket public, and disabling Config — 6 more actions gone.
- The **2 actions that remain** — creating an admin IAM user and mining
  crypto *inside the compromised account* — cannot be prevented by any
  foundation design. The landing zone's job is to **contain** them: the
  damage is billed to Dev, a budget alarm fires, a detective guardrail
  alerts on the new IAM user, and nothing outside Dev is touched.

### B. Manual account setup is a compliance coin flip

| Vending method | Fully compliant accounts (of 50) | Missing controls (total) |
|---|---:|---:|
| Manual setup (forget p = 0.30/control) | **2.9** | 119.8 |
| Account factory (forget p = 0.02/control) | **42.6** | 8.0 |

The analytic check explains why: the chance one account gets all 8
controls is (1 − p)⁸ — **0.058** manually versus **0.851** from a factory.
Nobody forgets a control on purpose; with 8 chances to forget per account,
human setup *mathematically* cannot keep up. This is why Control Tower's
Account Factory (or Account Factory for Terraform, AFT) exists: compliance
becomes the default state of a new account, not a checklist someone ran at
2 AM on a Friday.

## 5. Architecture

The diagram above shows the canonical layout:

1. **Management account** — the payer. Hosts AWS Organizations, IAM
   Identity Center, and billing. It runs *nothing* customer-facing, and
   SCPs do not apply to it (which is exactly why it must stay empty).
2. **Security OU** — `Log Archive` (immutable org-wide CloudTrail + Config)
   and `Audit` (read-only security tooling). Nobody deploys apps here.
3. **Infrastructure OU** — `Network` (Transit Gateway, shared VPCs) and
   `Shared Services` (CI/CD runners, ECR mirrors, DNS).
4. **Workloads OU** — one account per environment: `Dev`, `Staging`,
   `Prod`. Strictest SCPs live here.
5. **Sandbox OU** — personal playgrounds with auto-cleanup and an SCP
   denying expensive instance families (`p*`, `x*`), so a forgotten GPU
   experiment cannot become a surprise bill.

Guardrails flow **downward**: an SCP attached to the Workloads OU applies
to Dev, Staging, and Prod at once; a deny at the root applies to
everything except the management account.

### Organizations vs Control Tower vs Landing Zone Accelerator

| | AWS Organizations | AWS Control Tower | Landing Zone Accelerator (LZA) |
|---|---|---|---|
| Scope | DIY primitives (OUs, SCPs, billing) | Managed landing zone setup | Code-defined, enterprise-grade baseline |
| Setup effort | High — you design everything | Low — opinionated defaults | Medium — YAML config, full control |
| Guardrails | You write every SCP | Preventive/detective/proactive included | Fully customisable as code |
| Best for | Learning the primitives | Teams wanting a solid start fast | Regulated / large orgs |

> **Rule of thumb:** learn Organizations first, start real work with
> Control Tower, graduate to LZA when compliance lawyers start attending
> your standups.

## 6. Code

- [`landing_zone_sim.py`](landing_zone_sim.py) — the two experiments above.
  Run it: `python3 landing_zone_sim.py`
- [`organizations.tf`](organizations.tf) — the OU tree + three guardrail
  SCPs (deny-leave-org, approved regions, no expensive instances in Sandbox) as Terraform.
  Run only from the management account, and read `terraform plan` twice:
  SCPs are deny rules, and a bad one locks out real work. Test on the
  Sandbox OU first.

```jsonc
// The classic preventive guardrail: no one leaves the org, ever.
// Without it, a compromised account could leave and shed every SCP.
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyLeavingOrg",
    "Effect": "Deny",
    "Action": "organizations:LeaveOrganization",
    "Resource": "*"
  }]
}
```

## 7. Best practices & troubleshooting

1. **Keep the management account empty.** SCPs don't apply to it, so a
   workload there is outside every guardrail — and one compromised app
   server means compromised billing for the whole org.
2. **Start SCPs as deny-lists, not allow-lists.** Block known-bad actions
   first (leave org, disable logs, public S3). Full allow-listing is a
   month-3 project. *Symptom of getting this wrong:* `AccessDenied` on
   legitimate deploys with no obvious cause — check SCPs before IAM.
3. **Keep a tested break-glass path.** If an SCP denies `iam:*` broadly and
   Identity Center access breaks, recovery is a support ticket. Document
   and test emergency root access to the management account.
4. **One OU per environment class.** OUs are free. `Workloads/Prod` vs
   `Workloads/Dev` lets you say "no EC2 in dev after hours" without
   touching prod.
5. **Ship logs out on day one.** Org CloudTrail in the same account as
   your apps is a log you can't trust (Experiment A, action 5). The Log
   Archive account is not optional.
6. **Vend accounts, don't hand-build them.** Experiment B is the reason:
   2.9/50 compliant by hand is not a people problem, it's arithmetic.

## 8. Limitations

- Experiment A is a fixed 12-action checklist, not a red-team exercise; a
  real attacker chains weaknesses (e.g. a too-permissive cross-account
  trust) that this model assumes away. The "no trust Dev→Prod" assumption
  must be enforced in practice.
- Experiment B's forget probabilities (0.30 / 0.02) are illustrative. The
  conclusion is robust to the exact values — (1 − p)⁸ punishes any
  per-control error rate — but the precise counts would move.
- SCPs cap permissions; they do not fix vulnerable applications, leaked
  keys inside an account, or data already exfiltrated. Detective
  guardrails, budget alarms, and incident response still matter.
- Control Tower guardrail counts and LZA features change over time; check
  current AWS documentation before quoting specifics.

## 9. References

- AWS Well-Architected Framework — Security & Operational Excellence pillars
- AWS Control Tower documentation — guardrail reference, Account Factory
- AWS Organizations documentation — SCP evaluation logic and inheritance
- AWS prescriptive guidance — *Organizing your AWS environment using
  multiple accounts* (OU design patterns)
