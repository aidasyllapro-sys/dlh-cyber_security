# 6x02 — Identity at Scale

IAM audit and identity-hardening project for MedDefense Health Systems: SSO federation analysis, AWS IAM least-privilege remediation, HashiCorp Vault dynamic-credential (PAM) design, a repeatable IAM audit script, and a board-ready identity program brief.

## Context

MedDefense suffered a prior incident in which a compromised workstation escalated to Domain Admin through a dormant, over-privileged service account (`svc_epic_int`) and a lack of SSO meant off-boarding was never synchronized across systems. This project produces the evidence, corrected configurations, and reports the security team needs to close those gaps and to brief the CISO and the board.

## Environment

- Lab container: `6x02-identity-at-scale`, Ubuntu 22.04+.
- Workflow: connect by SSH, work inside `/home/student/6x02`, read source evidence from `/opt/meddefense/materials` (read-only — never edited).
- Editors: `vi`, `vim`, `emacs`, or `nano` only.
- Python: `python3`, standard library only (`csv`, `json`, `argparse`, `datetime`, `re`, `pathlib`, `collections`). No Docker commands are run inside the lab.
- Submitted artifacts (`.md`, `.py`, `.json`, `.xml`) are produced in `/home/student/6x02` and mirrored into this repository under `grc/6x02_iam_scale/`.

## Source materials (read-only, `/opt/meddefense/materials/`)

```text
sso/          Keycloak realm export, two captured SAML assertions, flow notes, decoded response reference
cloud_iam/    Three "before" AWS IAM policies, AWS environment observations, CIS AWS Foundations control map
pam/          Vault database-secrets and lease-revocation transcripts, svc_epic_int risk writeup, PAM migration candidates
iam_audit/    accounts.csv (21-account inventory), severity model, incident identity path
package/      CISO brief template, identity program evidence index
```

Every deliverable in this project is built strictly from these files. No account, policy value, timestamp, or finding is fabricated; where the materials do not cover something a deliverable would otherwise claim, that gap is stated explicitly in the deliverable itself rather than filled in.

## Deliverables and status

| File | Produces | Status |
|---|---|---|
| `README.md` | This file | Done |
| `keycloak_saml_config.md` | Task 1 — SAML SSO configuration reference | Done |
| `iam_policy_analysis.md` + corrected `iam_policies/*.json` | Cloud IAM least-privilege remediation | Pending |
| `vault_pam_lab.md` | Vault dynamic-credential / JIT design evidence | Pending |
| `audit_iam.py` + `iam_findings.json` | Repeatable, severity-scored IAM audit script | Pending |
| `iam_audit_report.md` | Findings report with evidence, severity, remediation | Pending |
| `cloud_security_assessment.md` | CIS AWS Foundations Benchmark posture review | Pending |
| `iam_program_brief.md` | Board/CISO-ready executive summary | Pending |

This table is updated as each task is completed.

## Validation discipline

Every Markdown deliverable is checked with `markdownlint` before delivery. Every script output (`iam_findings.json`, command transcripts) is produced by actually running the command against the real source data, never hand-written to look plausible. Required sections and required content values are checked against the task brief before a file is considered complete.
