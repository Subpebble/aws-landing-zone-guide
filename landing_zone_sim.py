#!/usr/bin/env python3
"""
Landing-zone blast-radius simulation (stdlib only).

Question: how much damage can one compromised workload account do under
three foundations -- (1) everything in a single AWS account,
(2) many accounts but no guardrails, (3) a landing zone (OUs + SCP
guardrails + a locked log-archive account + account vending)?

Two experiments:
  A. Deterministic attack checklist: 12 dangerous actions an attacker with
     admin in ONE workload account (Dev) tries. We count how many succeed
     and how many of the 12 accounts in the org are reachable.
  B. Monte Carlo account vending: 50 new accounts are created, each needing
     8 baseline controls (CloudTrail on, Config on, EBS encryption default,
     S3 Block Public Access, IMDSv2 enforced, root MFA, password policy,
     approved-region SCP). Manual setup forgets each control with p=0.30;
     an account factory (Control Tower Account Factory / AFT) with p=0.02.
     We measure fully-compliant accounts and accounts missing >=1 control.

These are illustrative probabilities, not AWS measurements -- the point is
the shape: isolation caps the blast radius, SCPs delete whole action
classes, and vending turns compliance from a coin flip into a default.

Run:  python3 landing_zone_sim.py
"""

import random
import statistics

# --------------------------------------------------------------------------
# Experiment A -- attack checklist
# --------------------------------------------------------------------------
# Each action: (name, blocked_by) where blocked_by names the landing-zone
# mechanism that stops it, or None if even a landing zone cannot stop it
# (damage inside the compromised account itself).
ACTIONS = [
    ("Delete production database",            "account isolation (Prod is another account)"),
    ("Read production S3 data",               "account isolation"),
    ("Stop production EC2 fleet",             "account isolation"),
    ("Disable org CloudTrail logging",        "SCP deny cloudtrail:StopLogging/DeleteTrail"),
    ("Delete centralized audit logs",         "log-archive account + SCP deny s3:DeleteBucket"),
    ("Leave the organization (escape SCPs)",  "SCP deny organizations:LeaveOrganization"),
    ("Launch GPU instances in a far region",  "SCP region restriction (ap-southeast-1/3)"),
    ("Create IAM user with AdministratorAccess", None),  # possible in own account; detective guardrail alerts
    ("Make an S3 bucket public (own account)",   "SCP deny s3:PutBucketPublicAccessBlock removal / BPA"),
    ("Disable AWS Config recorder",           "SCP deny config:DeleteConfigurationRecorder"),
    ("Assume a role into the Prod account",   "no cross-account trust Dev->Prod"),
    ("Mine crypto in the compromised account", None),  # contained, billed to Dev, budget alarm fires
]

ACCOUNTS = 12  # management, log-archive, audit, network, shared-services,
               # dev, staging, prod, sandbox x4


def experiment_a():
    print("A. One compromised workload account (Dev admin) -- 12 attack actions")
    print("-" * 74)
    configs = {
        # single account: everything is in the compromised account, no SCPs
        "single account, no guardrails": (len(ACTIONS), ACCOUNTS),
        # multi-account, no SCPs: isolation stops cross-account damage,
        # but logging/config/leave-org/public-bucket still succeed locally
        "multi-account, no SCPs": (
            sum(1 for _, b in ACTIONS if b is None or b.startswith(("SCP", "log-archive"))),
            1,
        ),
        # landing zone: only the two in-account actions remain
        "landing zone (OUs + SCPs)": (sum(1 for _, b in ACTIONS if b is None), 1),
    }
    for name, (succeeded, reachable) in configs.items():
        print(f"{name:<34} actions succeeding {succeeded:>2}/12   "
              f"accounts reachable {reachable:>2}/{ACCOUNTS}")
    print()
    print("   Actions a landing zone still cannot prevent (contained, not stopped):")
    for name, blocked_by in ACTIONS:
        if blocked_by is None:
            print(f"     - {name}")
    return configs


# --------------------------------------------------------------------------
# Experiment B -- Monte Carlo account vending
# --------------------------------------------------------------------------
CONTROLS = 8
NEW_ACCOUNTS = 50
TRIALS = 2000


def vend(p_forget, rng):
    """Return (fully compliant accounts, total missing controls)."""
    compliant = 0
    missing = 0
    for _ in range(NEW_ACCOUNTS):
        gaps = sum(1 for _ in range(CONTROLS) if rng.random() < p_forget)
        missing += gaps
        if gaps == 0:
            compliant += 1
    return compliant, missing


def experiment_b():
    print()
    print(f"B. Vending {NEW_ACCOUNTS} new accounts x {CONTROLS} baseline controls "
          f"({TRIALS} trials each)")
    print("-" * 74)
    for label, p in [("manual setup   (forget p=0.30/control)", 0.30),
                     ("account factory (forget p=0.02/control)", 0.02)]:
        rng = random.Random(42)
        compliant, missing = [], []
        for _ in range(TRIALS):
            c, m = vend(p, rng)
            compliant.append(c)
            missing.append(m)
        print(f"{label}: fully compliant "
              f"{statistics.mean(compliant):5.1f}/{NEW_ACCOUNTS} accounts, "
              f"missing controls {statistics.mean(missing):6.1f} total")
    # Analytic check: P(all 8 controls present) = (1-p)^8
    for label, p in [("manual", 0.30), ("factory", 0.02)]:
        print(f"   analytic P(one account fully compliant), {label}: "
              f"{(1 - p) ** CONTROLS:.3f}")


if __name__ == "__main__":
    experiment_a()
    experiment_b()
