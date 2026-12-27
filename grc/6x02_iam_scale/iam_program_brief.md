# Identity Program Brief for Dr. Morales

## Identity Posture Summary

We reviewed every user and service account in our internal systems (20 accounts) and every major configuration setting in our AWS cloud account (10 settings). Combined, this review found **8 Critical-severity problems** and **3 still-open High-severity problems** (one additional High-severity problem was already fixed during this project). "Critical" means a problem that, on its own, could give an attacker full administrative control or expose patient data; "High" means a serious weakness that makes a Critical-style attack easier. None of these are theoretical: six of the eight Critical problems describe the exact type of access that was actually used against us before.

## Connection to the Incident

The prior breach succeeded because a single stolen credential turned into full administrative control, through a service account that had been forgotten. This audit found that pattern still exists today: finding **IAM-001** is `svc_epic_int`, a service account with full administrative rights that has not been used in over three years and has no known purpose — the same kind of account used in the prior breach. Five more findings (**IAM-002** through **IAM-006**) are different accounts carrying that same type of unexplained, standing administrative access. We also found a cloud storage bucket holding backup patient records that was configured to allow anyone on the internet to read it (cloud finding on Observation #6), and a master administrative account for our cloud environment with no extra login protection at all (Observation #1).

## What Has Been Completed

- Analyzed and corrected three cloud configuration settings that granted far more access than needed, including one that could have exposed or deleted unrelated company data.
- Built and tested a working replacement for standing passwords on sensitive systems: instead of a password that works forever, the system now issues a temporary credential that expires on its own (demonstrated at 15 minutes to 1 hour) and can be shut off instantly the moment a problem is suspected — proven by actually cutting one off and confirming it stopped working immediately.
- Designed and documented a single sign-on system so that disabling one account turns off access everywhere at once, closing the gap that let two departed employees keep active accounts after the prior breach.
- Built a repeatable, automated review tool that scored all 20 internal accounts and will let us re-check our progress on a recurring basis, not just once.

## What Must Be Completed Before the Next Board Meeting

1. **Disable the six Critical-risk internal accounts** (findings IAM-001 through IAM-006), after confirming nothing depends on them. **Owner:** IT Security. **Target:** 7 days.
2. **Close the public patient-data cloud storage bucket and secure the master cloud account** (Observations #1 and #6). **Owner:** IT Security / Cloud Team. **Target:** immediate, within 48 hours.
3. **Move the remaining sensitive automated accounts onto the new expiring-credential system** proven in this project's lab work. **Owner:** IT Security, with each affected system's owner. **Target:** 30 days.

## What Requires Board Authorization or Budget

We are requesting authorization and budget to complete two structural changes that cannot be done as quick fixes: (1) a company-wide access-control guardrail system for our cloud account (AWS Organizations), which prevents this type of misconfiguration from happening again account-wide, not just one setting at a time; and (2) funded engineering time to finish moving every sensitive automated account onto the new expiring-credential system, not only the ones reviewed in this project. **Risk if deferred:** without board-level funding, these fixes remain one-off corrections to the specific problems we happened to find, rather than a structural change that prevents the next one.

## Board Resolution Requested

The Board authorizes immediate remediation of all Critical-severity identity findings and approves funding for a company-wide rollout of expiring, automatically-revoked credentials and cloud account guardrails, to be completed within 90 days.
